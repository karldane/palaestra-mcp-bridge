package muxer

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/mcp-bridge/mcp-bridge/config"
	"github.com/mcp-bridge/mcp-bridge/credential"
	"github.com/mcp-bridge/mcp-bridge/poolmgr"
	"github.com/mcp-bridge/mcp-bridge/shared"
	"github.com/mcp-bridge/mcp-bridge/store"
)

type ToolCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// ToolsCallRequest represents a tools/call request from the MCP client.
// The params contain "name" and "arguments" directly (not a "tools" array).
type ToolsCallRequest struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      interface{} `json:"id"`
	Method  string      `json:"method"`
	Params  struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
		// Tools field is for backward compatibility with older implementations
		Tools []ToolCall `json:"tools,omitempty"`
	} `json:"params,omitempty"`
}

type ToolMuxer struct {
	mu              sync.RWMutex
	backendPrefixes map[string]string
	poolManager     *poolmgr.PoolManager
	secrets         credential.SecretStore // legacy; used only if store is nil
	store           *store.Store           // SQLite store for per-user tokens
	config          *config.InternalConfig
}

func NewToolMuxer(pm *poolmgr.PoolManager, secrets credential.SecretStore, cfg *config.InternalConfig) *ToolMuxer {
	tm := &ToolMuxer{
		backendPrefixes: make(map[string]string),
		poolManager:     pm,
		secrets:         secrets,
		config:          cfg,
	}

	for backendID, backendCfg := range cfg.Backends {
		if backendCfg.ToolPrefix != "" {
			tm.backendPrefixes[backendCfg.ToolPrefix] = backendID
		}
	}

	return tm
}

// NewToolMuxerWithStore creates a ToolMuxer backed by a SQLite store for
// per-user credential lookup (replaces the broken os.Setenv approach).
// When store is non-nil, backend metadata is read from the DB; the config
// is only used as a fallback for tests or when the DB has no backends.
func NewToolMuxerWithStore(pm *poolmgr.PoolManager, st *store.Store, cfg *config.InternalConfig) *ToolMuxer {
	tm := &ToolMuxer{
		backendPrefixes: make(map[string]string),
		poolManager:     pm,
		store:           st,
		config:          cfg,
	}

	// Populate prefix map from DB first, fall back to config.
	if st != nil {
		if backends, err := st.ListBackends(); err == nil && len(backends) > 0 {
			for _, b := range backends {
				if b.ToolPrefix != "" {
					tm.backendPrefixes[b.ToolPrefix] = b.ID
				}
			}
			return tm
		}
	}

	// Fallback: populate from config.
	for backendID, backendCfg := range cfg.Backends {
		if backendCfg.ToolPrefix != "" {
			tm.backendPrefixes[backendCfg.ToolPrefix] = backendID
		}
	}

	return tm
}

func (tm *ToolMuxer) HandleToolsCall(userID string, body []byte) ([]byte, *PoolRouter, error) {
	var req ToolsCallRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, nil, fmt.Errorf("failed to parse tools/call request: %w", err)
	}

	// Get tool name from params (MCP spec uses params.name, not params.tools)
	toolName := req.Params.Name
	if toolName == "" && len(req.Params.Tools) > 0 {
		// Fallback to legacy format for backward compatibility
		toolName = req.Params.Tools[0].Name
	}
	if toolName == "" {
		return nil, nil, fmt.Errorf("no tool name in request params")
	}

	backendID, prefix, err := tm.findBackendForTool(toolName)
	if err != nil {
		return nil, nil, err
	}

	command, _, minPoolSize, maxPoolSize, _, _, ok, stdioFraming := tm.getBackendConfig(backendID)
	if !ok {
		return nil, nil, fmt.Errorf("backend %q not found in store or config", backendID)
	}
	transport, backendURL := tm.getBackendTransport(backendID)

	// Build explicit env for this user+backend.
	env, err := tm.BuildEnvForUser(userID, backendID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build env for user %q, backend %q: %w", userID, backendID, err)
	}

	// Get or create a per-user pool with the user's credentials in the env.
	pool := tm.poolManager.GetOrCreateUserPoolWithTransport(
		backendID, userID, command, backendURL, minPoolSize, maxPoolSize, env, transport, stdioFraming, nil,
	)

	router := &PoolRouter{
		Pool:        pool,
		UserID:      userID,
		Backend:     backendID,
		Prefix:      prefix,
		ShouldStrip: prefix != "",
		Dedicated:   true,
	}

	modifiedBody := body
	if prefix != "" {
		modifiedBody = tm.stripPrefixFromName(body, prefix)
	}

	return modifiedBody, router, nil
}

// BuildEnvForUser constructs a []string of "KEY=VALUE" pairs for the given
// user and backend. The precedence is (lowest to highest):
//  1. System environment (PATH, HOME, etc.)
//  2. User tokens (mapped via env_mappings if configured)
//  3. Systemwide backend env (can override user values)
//  4. Dynamic vars — resolved at spawn time from the user record (highest priority,
//     cannot be overridden by any configured env var). Template expressions in
//     steps 1–3 values are also resolved here via ResolveEnvTemplates.
//
// Returns an error if any template expression in the environment cannot be
// resolved. The backend must not be spawned when an error is returned.
func (tm *ToolMuxer) BuildEnvForUser(userID, backendID string) ([]string, error) {
	shared.Debugf("BuildEnvForUser called for userID: %s, backendID: %s", userID, backendID)
	// Start with essential system environment variables
	envMap := make(map[string]string)
	// Include essential system vars that many tools need
	if path := os.Getenv("PATH"); path != "" {
		envMap["PATH"] = path
	}
	if home := os.Getenv("HOME"); home != "" {
		envMap["HOME"] = home
	}
	if user := os.Getenv("USER"); user != "" {
		envMap["USER"] = user
	}
	shared.Debugf("Starting with %d essential system env vars", len(envMap))

	// Get backend configuration including env mappings.
	_, _, _, _, systemwideEnv, envMappings, ok, _ := tm.getBackendConfig(backendID)
	if !ok {
		shared.Debugf("No backend config found for %s, using legacy path", backendID)
		// Fallback: no backend config, just use legacy path.
		tm.buildLegacyEnv(userID, backendID, envMap)
		result := mapToSlice(envMap)
		shared.Debugf("Legacy env result: %d vars", len(result))
		return result, nil
	}
	shared.Debugf("Backend config for %s: %d systemwide vars, %d mappings", backendID, len(systemwideEnv), len(envMappings))

	// Step 1: Apply user tokens (lower priority than systemwide).
	if tm.store != nil {
		tokens, err := tm.store.GetUserTokensDecrypted(userID, backendID)
		if err != nil {
			shared.Debugf("Error getting user tokens for %s/%s: %v", userID, backendID, err)
		} else {
			shared.Debugf("Found %d user tokens for %s/%s", len(tokens), userID, backendID)
			for _, tok := range tokens {
				// SECURITY: Never log the actual token value
				shared.Debugf("Setting env from user token: %s", tok.EnvKey)
				envMap[tok.EnvKey] = tok.Value
			}
		}
	} else if tm.secrets != nil {
		// Legacy path: use old SecretStore for tests.
		backendCfg, cfgOK := tm.config.Backends[backendID]
		if cfgOK {
			for _, secretRef := range backendCfg.Secrets {
				value, err := tm.secrets.Get(userID, secretRef.EnvKey)
				if err == nil {
					// SECURITY: Never log the actual secret value
					shared.Debugf("Setting env from legacy secret: %s", secretRef.EnvKey)
					envMap[secretRef.EnvKey] = value
				}
			}
		}
	}

	shared.Debugf("Env after user tokens: %d vars", len(envMap))

	// Step 2: Map user token keys to backend-specific keys (if mappings configured).
	if len(envMappings) > 0 {
		shared.Debugf("Applying env mappings for %d keys", len(envMappings))
		mappedEnv := make(map[string]string)
		for userKey, value := range envMap {
			// Check if this key has a mapping.
			if backendKey, hasMapping := envMappings[userKey]; hasMapping {
				// Map to backend-specific key.
				// SECURITY: Only log keys, not values
				shared.Debugf("Mapping user key %s -> backend key %s", userKey, backendKey)
				mappedEnv[backendKey] = value
			} else {
				// No mapping - pass through unchanged.
				mappedEnv[userKey] = value
			}
		}
		envMap = mappedEnv
		shared.Debugf("Env after mapping: %d vars", len(envMap))
	}

	// Step 3: Apply systemwide backend env (higher priority — can override user values).
	for k, v := range systemwideEnv {
		if _, wasSet := envMap[k]; wasSet {
			shared.Debugf("muxer: env override: user value for %q replaced by systemwide default", k)
		}
		// SECURITY: Only log key name, not value (systemwide env may contain sensitive data)
		shared.Debugf("Setting systemwide env: %s", k)
		envMap[k] = v
	}

	// Step 4: Resolve {{template}} expressions and inject dynamic vars.
	// This step runs after all configured env vars have been merged so that
	// template expressions in systemwide values are also resolved. Dynamic vars
	// are then injected at the highest priority — they cannot be overridden by
	// any configured env var.
	//
	// We only fetch the user record when at least one env value actually contains
	// template syntax, avoiding a DB round-trip for the common case.
	if tm.store != nil && envMapHasTemplates(envMap) {
		user, err := tm.store.GetUser(userID)
		if err != nil {
			return nil, fmt.Errorf("BuildEnvForUser: failed to fetch user %q: %w", userID, err)
		}

		// Resolve any {{template}} expressions present in the accumulated env.
		resolved, err := ResolveEnvTemplates(envMap, user)
		if err != nil {
			return nil, fmt.Errorf("BuildEnvForUser: template resolution failed: %w", err)
		}
		envMap = resolved
	}

	result := mapToSlice(envMap)
	shared.Debugf("Final env for user %s, backend %s: %d vars", userID, backendID, len(result))
	return result, nil
}

// buildLegacyEnv handles the fallback path when no backend config is found.
func (tm *ToolMuxer) buildLegacyEnv(userID, backendID string, envMap map[string]string) {
	if tm.store != nil {
		tokens, err := tm.store.GetUserTokensDecrypted(userID, backendID)
		if err == nil {
			for _, tok := range tokens {
				envMap[tok.EnvKey] = tok.Value
			}
		}
	} else if tm.secrets != nil {
		backendCfg, cfgOK := tm.config.Backends[backendID]
		if cfgOK {
			for _, secretRef := range backendCfg.Secrets {
				value, err := tm.secrets.Get(userID, secretRef.EnvKey)
				if err == nil {
					envMap[secretRef.EnvKey] = value
				}
			}
		}
	}
}

// mapToSlice converts a map to a []string of "KEY=VALUE" pairs.
func mapToSlice(m map[string]string) []string {
	result := make([]string, 0, len(m))
	for k, v := range m {
		result = append(result, k+"="+v)
	}
	return result
}

func (tm *ToolMuxer) findBackendForTool(toolName string) (string, string, error) {
	backendID, prefix, err := tm.FindBackendForTool(toolName)
	if err != nil {
		return "", "", err
	}
	return backendID, prefix, nil
}

// FindBackendForTool returns the backend ID and prefix for a given tool name.
// This is exported so other packages can use it without calling HandleToolsCall.
func (tm *ToolMuxer) FindBackendForTool(toolName string) (string, string, error) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	for prefix, backendID := range tm.backendPrefixes {
		if strings.HasPrefix(toolName, prefix+"_") || strings.HasPrefix(toolName, prefix+"/") {
			return backendID, prefix, nil
		}
	}

	// Single-backend fallback: if there's exactly one backend, route everything there.
	ids := tm.listBackendIDs()
	if len(ids) == 1 {
		return ids[0], "", nil
	}

	return "", "", fmt.Errorf("no backend found for tool: %s", toolName)
}

func (tm *ToolMuxer) stripPrefix(body []byte, prefix string) []byte {
	var req map[string]interface{}
	if err := json.Unmarshal(body, &req); err != nil {
		return body
	}

	params, ok := req["params"].(map[string]interface{})
	if !ok {
		return body
	}

	tools, ok := params["tools"].([]interface{})
	if !ok || len(tools) == 0 {
		return body
	}

	tool, ok := tools[0].(map[string]interface{})
	if !ok {
		return body
	}

	if name, ok := tool["name"].(string); ok {
		stripped := strings.TrimPrefix(name, prefix+"_")
		stripped = strings.TrimPrefix(stripped, prefix+"/")
		tool["name"] = stripped
	}

	newBody, _ := json.Marshal(req)
	return newBody
}

// stripPrefixFromName strips the prefix from params.name (correct MCP format)
func (tm *ToolMuxer) stripPrefixFromName(body []byte, prefix string) []byte {
	var req map[string]interface{}
	if err := json.Unmarshal(body, &req); err != nil {
		return body
	}

	params, ok := req["params"].(map[string]interface{})
	if !ok {
		return body
	}

	if name, ok := params["name"].(string); ok {
		stripped := strings.TrimPrefix(name, prefix+"_")
		stripped = strings.TrimPrefix(stripped, prefix+"/")
		params["name"] = stripped
	}

	newBody, _ := json.Marshal(req)
	return newBody
}

func (tm *ToolMuxer) GetPrefixForBackend(backendID string) string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	for prefix, bid := range tm.backendPrefixes {
		if bid == backendID {
			return prefix
		}
	}
	return ""
}

// getBackendConfig retrieves backend configuration. It checks the SQLite store
// first (DB is source of truth), then falls back to the config map.
// Returns command, poolSize, minPoolSize, maxPoolSize, env (systemwide), envMappings (key mappings), and ok.
func (tm *ToolMuxer) getBackendConfig(backendID string) (command string, poolSize, minPoolSize, maxPoolSize int, env map[string]string, envMappings map[string]string, ok bool, stdioFraming string) {
	// Try store first.
	if tm.store != nil {
		b, err := tm.store.GetBackend(backendID)
		if err == nil {
			var envMap map[string]string
			if b.Env != "" && b.Env != "{}" {
				envStr := b.Env
				// Handle double-quoted JSON string format
				if strings.HasPrefix(envStr, "\"") && strings.HasSuffix(envStr, "\"") {
					var unquoted string
					if err := json.Unmarshal([]byte(envStr), &unquoted); err == nil {
						envStr = unquoted
					}
				}
				if jsonErr := json.Unmarshal([]byte(envStr), &envMap); jsonErr != nil {
					envMap = nil
				}
			}
			if envMap == nil {
				envMap = make(map[string]string)
			}

			var mappings map[string]string
			if b.EnvMappings != "" && b.EnvMappings != "{}" {
				mappingsStr := b.EnvMappings
				// Handle double-quoted JSON string format
				if strings.HasPrefix(mappingsStr, "\"") && strings.HasSuffix(mappingsStr, "\"") {
					var unquoted string
					if err := json.Unmarshal([]byte(mappingsStr), &unquoted); err == nil {
						mappingsStr = unquoted
					}
				}
				if jsonErr := json.Unmarshal([]byte(mappingsStr), &mappings); jsonErr != nil {
					mappings = nil
				}
			}
			if mappings == nil {
				mappings = make(map[string]string)
			}

			// Use MinPoolSize/MaxPoolSize if set, otherwise fall back to PoolSize
			minSize := b.MinPoolSize
			maxSize := b.MaxPoolSize
			if minSize == 0 {
				minSize = 1
			}
			if maxSize == 0 {
				maxSize = minSize // 0 means unlimited, but we'll use min for default
			}

			framing := b.StdioFraming
			if framing == "" {
				framing = "newline"
			}
			return b.Command, b.PoolSize, minSize, maxSize, envMap, mappings, true, framing
		}
	}

	// Fallback to config.
	if bc, found := tm.config.Backends[backendID]; found {
		framing := bc.StdioFraming
		if framing == "" {
			framing = "newline"
		}
		return bc.Command, bc.PoolSize, bc.PoolSize, bc.PoolSize, bc.Env, nil, true, framing
	}

	return "", 0, 0, 0, nil, nil, false, "newline"
}

// getBackendTransport returns the transport ("stdio" or "streamable_http") and
// endpoint URL for a backend, preferring the SQLite store over the config map.
func (tm *ToolMuxer) getBackendTransport(backendID string) (string, string) {
	if tm.store != nil {
		if b, err := tm.store.GetBackend(backendID); err == nil {
			transport := b.Transport
			if transport == "" {
				transport = "stdio"
			}
			return transport, b.URL
		}
	}
	if bc, found := tm.config.Backends[backendID]; found {
		transport := bc.Transport
		if transport == "" {
			transport = "stdio"
		}
		return transport, bc.URL
	}
	return "stdio", ""
}

// listBackendIDs returns all backend IDs, preferring the DB store.
func (tm *ToolMuxer) listBackendIDs() []string {
	if tm.store != nil {
		if backends, err := tm.store.ListBackends(); err == nil && len(backends) > 0 {
			ids := make([]string, 0, len(backends))
			for _, b := range backends {
				ids = append(ids, b.ID)
			}
			return ids
		}
	}
	ids := make([]string, 0, len(tm.config.Backends))
	for id := range tm.config.Backends {
		ids = append(ids, id)
	}
	return ids
}

// RefreshPrefixes reloads the tool prefix map from the DB. Call this after
// backends are added/edited via the web UI so routing picks up changes.
func (tm *ToolMuxer) RefreshPrefixes() {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	tm.backendPrefixes = make(map[string]string)

	if tm.store != nil {
		if backends, err := tm.store.ListBackends(); err == nil && len(backends) > 0 {
			for _, b := range backends {
				if b.ToolPrefix != "" {
					tm.backendPrefixes[b.ToolPrefix] = b.ID
				}
			}
			return
		}
	}

	for backendID, backendCfg := range tm.config.Backends {
		if backendCfg.ToolPrefix != "" {
			tm.backendPrefixes[backendCfg.ToolPrefix] = backendID
		}
	}
}

type PoolRouter struct {
	Pool        *poolmgr.Pool
	UserID      string
	Backend     string
	Prefix      string
	ShouldStrip bool
	Dedicated   bool
}

func (pr *PoolRouter) StripPrefix(body []byte) []byte {
	if !pr.ShouldStrip || pr.Prefix == "" {
		return body
	}

	var req map[string]interface{}
	if err := json.Unmarshal(body, &req); err != nil {
		return body
	}

	params, ok := req["params"].(map[string]interface{})
	if !ok {
		return body
	}

	tools, ok := params["tools"].([]interface{})
	if !ok || len(tools) == 0 {
		return body
	}

	tool, ok := tools[0].(map[string]interface{})
	if !ok {
		return body
	}

	if name, ok := tool["name"].(string); ok {
		stripped := strings.TrimPrefix(name, pr.Prefix+"_")
		stripped = strings.TrimPrefix(stripped, pr.Prefix+"/")
		tool["name"] = stripped
	}

	newBody, _ := json.Marshal(req)
	return newBody
}

func (pr *PoolRouter) AddPrefix(body []byte) []byte {
	if pr.Prefix == "" {
		return body
	}

	var req map[string]interface{}
	if err := json.Unmarshal(body, &req); err != nil {
		return body
	}

	params, ok := req["params"].(map[string]interface{})
	if !ok {
		return body
	}

	tools, ok := params["tools"].([]interface{})
	if !ok || len(tools) == 0 {
		return body
	}

	tool, ok := tools[0].(map[string]interface{})
	if !ok {
		return body
	}

	if name, ok := tool["name"].(string); ok {
		tool["name"] = pr.Prefix + "_" + name
	}

	newBody, _ := json.Marshal(req)
	return newBody
}
