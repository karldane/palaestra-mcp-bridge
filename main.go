package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mcp-bridge/mcp-bridge/auth"
	"github.com/mcp-bridge/mcp-bridge/config"
	"github.com/mcp-bridge/mcp-bridge/enforcer"
	"github.com/mcp-bridge/mcp-bridge/internal/mailer"
	"github.com/mcp-bridge/mcp-bridge/internal/twofa"
	"github.com/mcp-bridge/mcp-bridge/muxer"
	"github.com/mcp-bridge/mcp-bridge/poolmgr"
	"github.com/mcp-bridge/mcp-bridge/shared"
	"github.com/mcp-bridge/mcp-bridge/store"
	"github.com/mcp-bridge/mcp-bridge/web"
)

// userStoreAdapter wraps *store.Store to implement enforcer.UserStore
type userStoreAdapter struct {
	store *store.Store
}

func (a *userStoreAdapter) GetUser(id string) (*enforcer.User, error) {
	u, err := a.store.GetUser(id)
	if err != nil {
		return nil, err
	}
	return &enforcer.User{ID: u.ID, Email: u.Email, Role: u.Role}, nil
}

func main() {
	seedUser := flag.Bool("seed", false, "Seed a default test user (admin@localhost / admin) if no users exist")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	insecureTesting := flag.Bool("INSECURE_TESTING_MODE", false, "Enable insecure testing mode on port 8081 (no auth, admin user)")
	precacheEmail := flag.String("precache-tooling", "", "User email for manual backend tool precaching (runs precache and exits). In normal operation, precaching is triggered automatically via the admin UI.")
	flag.Parse()

	if *versionFlag {
		fmt.Println("mcp-bridge version 1.0.0")
		os.Exit(0)
	}

	// Precache mode - scan backends and cache tools, then exit
	if *precacheEmail != "" {
		dbPath := os.Getenv("DB_PATH")
		if dbPath == "" {
			dbPath = "mcp-bridge.db"
		}
		st, err := store.New(dbPath)
		if err != nil {
			log.Fatalf("Failed to open database: %v", err)
		}
		defer st.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()

		err = RunPrecache(ctx, PrecacheConfig{
			UserEmail: *precacheEmail,
			Store:     st,
		})
		if err != nil {
			log.Fatalf("Precache failed: %v", err)
		}
		os.Exit(0)
	}
	shared.Info("MCP Bridge starting...")

	command := os.Getenv("COMMAND")
	if command == "" {
		command = "sh -c 'cat; sleep 1'"
	}

	poolSize := 2
	if s := os.Getenv("POOL_SIZE"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			poolSize = n
		}
	}

	port := "8020"
	if p := os.Getenv("PORT"); p != "" {
		port = p
	}

	// Load config file if present (optional — env vars still work without it)
	var cfg *config.InternalConfig

	configPath := os.Getenv("CONFIG_FILE")
	if configPath == "" {
		configPath = "config.yaml"
	}

	if loadedCfg, err := config.Load(configPath); err == nil {
		cfg = loadedCfg
		if cfg.Server.Port != "" {
			port = cfg.Server.Port
		}
		// Initialize log level from config
		shared.SetLogLevel(cfg.Server.LogLevel)
		shared.Infof("loaded config from %s with %d backends, authCodeTTL=%v, accessTokenTTL=%v",
			configPath, len(cfg.Backends), cfg.Server.AuthCodeTTL, cfg.Server.AccessTokenTTL)
	} else {
		shared.Infof("no config file loaded (tried %s): %v", configPath, err)
		// No config file — single backend mode using env vars
		cfg = &config.InternalConfig{
			Server: config.ServerConfig{
				Port:                 port,
				LogLevel:             "info",
				AuthCodeTTL:          "10m",
				AccessTokenTTL:       "90d",
				AuthCodeTTLParsed:    auth.DefaultCodeTTL,
				AccessTokenTTLParsed: 90 * 24 * time.Hour,
			},
			Backends: map[string]config.BackendConfig{
				"default": {
					Command:  command,
					PoolSize: poolSize,
				},
			},
		}
	}

	// ---- SQLite store ----
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "mcp-bridge.db"
	}
	st, err := store.New(dbPath)
	if err != nil {
		log.Fatalf("failed to open database: %v", err)
	}
	defer st.Close()

	// Verify encryption key is available and working
	// The keystore must be able to decrypt existing tokens
	ks := st.KeyStore()
	if ks == nil {
		shared.Errorf("FATAL: Keystore not initialized - encryption key is required")
		shared.Errorf("Set ENCRYPTION_KEY or ENCRYPTION_KEY_FILE environment variable")
		log.Fatalf("keystore not initialized")
	}

	// Try to decrypt an existing token to verify the encryption key is valid
	testToken, err := st.GetUserTokenDecrypted("58993e3001a71e9e8cd3a21fc1cd9430", "atlassian", "API_TOKEN")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Fresh DB — no tokens stored yet, but the key loaded fine.
			shared.Infof("Encryption key: OK (fresh database, no tokens to verify against)")
		} else if strings.Contains(err.Error(), "keystore not initialized") || strings.Contains(err.Error(), "neither") {
			shared.Errorf("FATAL: Encryption key not loaded - tokens cannot be decrypted")
			shared.Errorf("Set ENCRYPTION_KEY (value) or ENCRYPTION_KEY_FILE (path) environment variable")
			log.Fatalf("encryption key required")
		} else {
			shared.Errorf("FATAL: Encryption key error: %v", err)
			log.Fatalf("encryption key error: %v", err)
		}
	} else if len(testToken) == 0 {
		shared.Warnf("WARNING: Decryption succeeded but API_TOKEN is empty (no credentials stored)")
		shared.Infof("Encryption key: OK (key is valid, tokens will be passed as empty)")
	} else {
		shared.Infof("Encryption key: OK (decrypted token length=%d)", len(testToken))
	}

	// Migrate any remaining plaintext tokens to encrypted format.
	// This is idempotent - already-encrypted tokens are skipped.
	if err := st.MigrateSecrets(context.Background()); err != nil {
		shared.Warnf("Secret migration warning: %v", err)
	}

	// Verify all encrypted tokens can be decrypted with the current key.
	success, fail, err := st.VerifyEncryptedSecrets(context.Background())
	if err != nil {
		shared.Warnf("Secret verification error: %v", err)
	} else {
		shared.Infof("Secret verification: %d OK, %d failed", success, fail)
		if fail > 0 {
			shared.Warnf("WARNING: %d secrets failed verification - backends using those tokens will fail", fail)
		}
	}

	// Seed a default user if requested via flag, or automatically on fresh DB
	// (seedDefaultUser is idempotent — skips if admin@localhost already exists).
	if *seedUser {
		seedDefaultUser(st)
	} else {
		// Auto-seed on first run when no users exist at all.
		if users, err := st.ListUsers(); err == nil && len(users) == 0 {
			seedDefaultUser(st)
		}
	}

	// Seed backends from config into DB if the DB has none yet.
	// This provides a migration path: existing config.yaml backends are
	// imported into SQLite on first run, after which the DB is authoritative.
	seedBackendsFromConfig(st, cfg)

	// ---- Idle timeout for per-user pools ----
	idleTimeout := poolmgr.DefaultIdleTimeout
	if s := os.Getenv("IDLE_TIMEOUT"); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			idleTimeout = d
		}
	}

	// ---- Pool manager with GC ----
	pm := poolmgr.NewPoolManagerWithGC(command, poolSize, idleTimeout)
	defer pm.ShutdownAll()

	// ---- Tool muxer backed by SQLite store ----
	toolMuxer := muxer.NewToolMuxerWithStore(pm, st, cfg)

	// ---- Auth handler ----
	issuer := os.Getenv("ISSUER")
	if issuer == "" {
		issuer = "http://localhost:" + port
	}

	authHandler := &auth.Handler{
		Store:    st,
		Issuer:   issuer,
		CodeTTL:  cfg.Server.AuthCodeTTLParsed,
		TokenTTL: cfg.Server.AccessTokenTTLParsed,
	}

	// ---- Enforcer initialization ----
	enforcerConfig := enforcer.DefaultEnforcerConfig()
	enforcerConfig.Enabled = true
	enforcerConfig.EnableDescriptionDecoration = true
	enforcerConfig.EnableKillSwitch = true

	var enf *enforcer.Enforcer
	if enforcerConfig.Enabled {
		var err error
		// Wrap the store.User in an adapter that implements enforcer.UserStore
		userStore := &userStoreAdapter{store: st}
		enf, err = enforcer.NewEnforcer(enforcerConfig, store.NewEnforcerStore(st.DB()), userStore)
		if err != nil {
			shared.Errorf("Failed to initialize enforcer: %v", err)
			shared.Errorf("Continuing without policy enforcement")
			enf = nil
		} else {
			shared.Infof("Enforcer initialized with policy enforcement")
			enf.StartRateLimitRefill(context.Background(), time.Second)
		}
	}

	// ---- Enforcer tool profile scanner ----
	// Scan self-reporting backends at startup to populate enforcer_tool_profiles.
	// Run in background goroutines to not block startup - bridge becomes ready immediately,
	// scans complete in parallel in the background.
	if enf != nil {
		go scanSelfReportingBackends(st, shared.Infof, shared.Warnf)
		go loadOverridesIntoResolver(st, enf, shared.Infof, shared.Warnf)
	}

	// ---- Wire up app ----
	a := &app{
		store:       st,
		auth:        authHandler,
		poolManager: pm,
		toolMuxer:   toolMuxer,
		config:      cfg,
		enforcer:    enf,
	}

	// Wire up approval executor if enforcer is enabled
	if enf != nil {
		executor := web.NewApprovalRequestExecutor(pm, func(userID, backendID string) *poolmgr.Pool {
			return a.getPoolForUser(userID, backendID)
		}, func(backendID string) string {
			return toolMuxer.GetPrefixForBackend(backendID)
		})
		enf.SetExecutor(executor)
	}

	// Auto-precache backends that have no cached tools at startup
	if allUncached, err := st.GetUncachedBackends(); err == nil && len(allUncached) > 0 {
		var uncached []string
		for _, id := range allUncached {
			if id == "mcpbridge" {
				continue
			}
			uncached = append(uncached, id)
		}

		if len(uncached) > 0 {
			shared.Infof("Auto-precaching %d backend(s) with missing tool cache: %s", len(uncached), strings.Join(uncached, ", "))
			go func() {
				pcCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()
				pcCfg := PrecacheConfig{Store: st}
				for _, backendID := range uncached {
					if _, err := RunPrecacheForBackend(pcCtx, pcCfg, backendID); err != nil {
						shared.Warnf("Startup precache failed for %s: %v", backendID, err)
						st.SetBackendPrecacheError(backendID, err.Error())
					}
				}
			}()
		}
	}

	// Start background retry loop for unavailable backends
	go StartBackendRetryLoop(context.Background(), st)

	// ---- HTTP routing ----
	mux := http.NewServeMux()

	// OAuth endpoints — NOT behind auth middleware
	authHandler.Register(mux)

	// Web UI — cookie-based session auth (NOT behind OAuth middleware)
	templateDir := os.Getenv("TEMPLATE_DIR")
	if templateDir == "" {
		templateDir = "templates"
	}
	webHandler, err := web.NewHandler(st, templateDir)
	if err != nil {
		log.Fatalf("failed to load web templates: %v", err)
	}
	webHandler.PoolManager = pm // Wire pool manager for admin pool status
	webHandler.Enforcer = enf   // Wire enforcer for admin UI
	webHandler.Mailer = mailer.NewSmtpSender(mailer.SmtpConfig{
		Host:     cfg.SMTP.Host,
		Port:     cfg.SMTP.Port,
		User:     cfg.SMTP.User,
		Password: cfg.SMTP.Password,
		From:     cfg.SMTP.From,
		FromName: cfg.SMTP.FromName,
		UseTLS:   cfg.SMTP.UseTLS,
		Timeout:  cfg.SMTP.TimeoutParsed,
	})
	webHandler.PublicURL = cfg.Server.PublicURL
	webHandler.InviteExpiry = cfg.Server.InviteExpiryParsed
	webHandler.AuthMode = cfg.Auth.Mode
	webHandler.InviteAllowExisting = cfg.Server.InviteAllowExisting

	// Wire two-factor authentication. The manager is enabled only when at
	// least one method is configured. ALLOW_TWOFA_BYPASS is a dev/testing
	// safety valve and is deliberately not set in production.
	twoFAMethods := cfg.Auth.TwoFactor.Methods
	if len(twoFAMethods) > 0 && strings.EqualFold(os.Getenv("ALLOW_TWOFA_BYPASS"), "1") {
		webHandler.TwoFABypass = true
		log.Printf("WARNING: ALLOW_TWOFA_BYPASS is set — 2FA verification is bypassed. DO NOT USE IN PRODUCTION.")
	}
	if len(twoFAMethods) > 0 {
		twoFAMgr, twoFAErr := twofa.NewManager(st, twoFAMethods, cfg.Auth.TwoFactor.TwoFactorRequired())
		if twoFAErr != nil {
			log.Fatalf("failed to init 2FA: %v", twoFAErr)
		}
		webHandler.TwoFA = twoFAMgr
		webHandler.TwoFAMethods = twoFAMethods
	}
	// Wire live reload: when an admin creates/edits/deletes a backend via the
	// web UI, refresh the muxer prefix map and tear down stale pools so that
	// subsequent requests pick up the new configuration immediately.
	webHandler.OnBackendChange = func(backendID string, triggerUserID string) {
		toolMuxer.RefreshPrefixes()
		removed := pm.RemovePoolsByBackend(backendID)
		shared.Infof("backend %s changed: refreshed prefixes, removed %d pool(s)", backendID, removed)

		if triggerUserID != "" {
			go func() {
				pcCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				defer cancel()
				pcCfg := PrecacheConfig{
					UserID: triggerUserID,
					Store:  st,
				}
				n, err := RunPrecacheForBackend(pcCtx, pcCfg, backendID)
				if err != nil {
					shared.Warnf("backend %s: precache failed: %v", backendID, err)
					st.SetBackendPrecacheError(backendID, err.Error())
				} else {
					shared.Infof("backend %s: precached %d tool(s) after change", backendID, n)
				}
			}()
		}
	}
	// Wire refresh-tools: when admin clicks "Refresh Tools", run precache synchronously.
	webHandler.OnRefreshTools = func(backendID string, triggerUserID string) (int, error) {
		pcCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pcCfg := PrecacheConfig{
			UserID: triggerUserID,
			Store:  st,
		}
		return RunPrecacheForBackend(pcCtx, pcCfg, backendID)
	}

	// Wire probe: when admin clicks "Test" on a backend, spawn a temporary
	// process and attempt the MCP handshake, returning JSON result bytes.
	webHandler.OnProbeBackend = func(backendID string, userID string) ([]byte, error) {
		b, err := st.GetBackend(backendID)
		if err != nil {
			return nil, fmt.Errorf("backend %s found: %w", backendID, err)
		}
		// Build the environment: start with base env
		env := os.Environ()

		// Apply Env mappings with a dummy token for testing
		// The mappings convert user token keys to backend-specific keys
		if b.EnvMappings != "" && b.EnvMappings != "{}" {
			var mappings map[string]string
			if err := json.Unmarshal([]byte(b.EnvMappings), &mappings); err == nil {
				// Use a dummy token value for testing - the user can put their
				// actual token in Env template if they want real auth
				dummyToken := "probe_test_token"
				for _, backendKey := range mappings {
					env = append(env, backendKey+"="+dummyToken)
				}
			}
		}

		// Parse backend env and resolve templates against the requesting user
		if b.Env != "" && b.Env != "{}" {
			var envStr = b.Env
			if strings.HasPrefix(envStr, "\"") && strings.HasSuffix(envStr, "\"") {
				var unquoted string
				if err := json.Unmarshal([]byte(envStr), &unquoted); err == nil {
					envStr = unquoted
				}
			}
			var envMap map[string]string
			if err := json.Unmarshal([]byte(envStr), &envMap); err == nil && len(envMap) > 0 {
				envMap = resolveTemplatesForUser(envMap, userID, st)
				for k, v := range envMap {
					env = append(env, k+"="+v)
				}
			}
		}

		// Debug: log backend being probed (don't log env var values)
		shared.Debugf("ProbeBackend: backend=%s, command=%q, transport=%s, env_count=%d", backendID, b.Command, b.Transport, len(env))

		if b.Transport == "streamable_http" {
			headers := make(map[string]string)
			for _, kv := range env {
				if idx := strings.Index(kv, "="); idx > 0 {
					key := kv[:idx]
					if key != "PATH" && key != "HOME" && key != "USER" {
						headers[key] = kv[idx+1:]
					}
				}
			}
			result := poolmgr.ProbeHTTPBackend(b.URL, headers, 30*time.Second)
			return json.Marshal(result)
		}

		result := poolmgr.ProbeBackend(b.Command, env, 30*time.Second, b.StdioFraming)
		return json.Marshal(result)
	}

	// Wire resolve-env: compute the full runtime environment for a backend
	// preview, including user tokens mapped through env_mappings and template
	// expressions resolved against the requesting user.
	webHandler.OnResolveEnv = func(envJSON string, mappingsJSON string, backendID string, userID string) (map[string]string, error) {
		var envStr = envJSON
		if strings.HasPrefix(envStr, "\"") && strings.HasSuffix(envStr, "\"") {
			var unquoted string
			if err := json.Unmarshal([]byte(envStr), &unquoted); err == nil {
				envStr = unquoted
			}
		}
		var formEnv map[string]string
		if err := json.Unmarshal([]byte(envStr), &formEnv); err != nil {
			return nil, fmt.Errorf("invalid env JSON: %w", err)
		}

		var mappings map[string]string
		if mappingsJSON != "" && mappingsJSON != "{}" {
			var ms string = mappingsJSON
			if strings.HasPrefix(ms, "\"") && strings.HasSuffix(ms, "\"") {
				var unquoted string
				if err := json.Unmarshal([]byte(ms), &unquoted); err == nil {
					ms = unquoted
				}
			}
			if err := json.Unmarshal([]byte(ms), &mappings); err != nil {
				return nil, fmt.Errorf("invalid env_mappings JSON: %w", err)
			}
		}

		// Build the full env: start with essential system vars
		result := make(map[string]string)
		if path := os.Getenv("PATH"); path != "" {
			result["PATH"] = path
		}
		if home := os.Getenv("HOME"); home != "" {
			result["HOME"] = home
		}
		if user := os.Getenv("USER"); user != "" {
			result["USER"] = user
		}

		// Step 1: Add user tokens (if we have a backend to look them up for)
		if backendID != "" {
			tokens, err := st.GetUserTokensDecrypted(userID, backendID)
			if err == nil {
				for _, tok := range tokens {
					result[tok.EnvKey] = tok.Value
				}
			}
		}

		// Step 2: Apply env mappings (convert user token keys to backend keys)
		if len(mappings) > 0 {
			mapped := make(map[string]string)
			for userKey, value := range result {
				if backendKey, hasMapping := mappings[userKey]; hasMapping {
					mapped[backendKey] = value
				} else {
					mapped[userKey] = value
				}
			}
			result = mapped
		}

		// Step 3: Apply form env as systemwide (highest priority)
		for k, v := range formEnv {
			result[k] = v
		}

		// Step 4: Resolve templates
		result = resolveTemplatesForUser(result, userID, st)
		return result, nil
	}
	webHandler.Register(mux)

	// Health checks — NOT behind auth middleware
	mux.HandleFunc("/healthz", healthzHandler)
	mux.HandleFunc("/readyz", readyzHandler(a))
	mux.HandleFunc("/sse", sseHandler(a))

	// Root path - MCP Streamable HTTP (behind auth middleware)
	mcpBridgeServer := NewMCPBridgeServer(a, toolMuxer)
	mux.Handle("/", authHandler.Middleware(mcpBridgeServer.Handler()))

	// MCP v2 endpoint - Streamable HTTP with lazy-loading tool discovery
	v2Handler := v2HandleWrapper(a)
	mux.Handle("/mcp/v2", authHandler.Middleware(v2Handler))
	mux.Handle("/mcp", authHandler.Middleware(v2Handler))

	shared.Infof("MCP SSE Bridge started on :%s (command=%s, pool=%d, db=%s, idleGC=%s)",
		port, command, poolSize, dbPath, idleTimeout)

	// Start insecure testing server on port 8081 if enabled
	if *insecureTesting {
		fmt.Println("================================================================================")
		fmt.Println("                    *** INSECURE TESTING MODE ENABLED ***                     ")
		fmt.Println("                                                                                ")
		fmt.Println("  THIS BRIDGE IS RUNNING IN INSECURE TESTING MODE.                             ")
		fmt.Println("  Port 8081 is open WITHOUT AUTHENTICATION - DO NOT EXPOSE TO THE INTERNET!   ")
		fmt.Println("  All requests on port 8081 are authenticated as admin user.                  ")
		fmt.Println("================================================================================")

		// Get admin user from DB
		adminUser, err := st.GetUserByEmail("admin@localhost")
		if err != nil {
			log.Fatalf("INSECURE_TESTING_MODE requires admin@localhost user to exist: %v", err)
		}

		// Create mux for testing server (same as production but without auth)
		testMux := http.NewServeMux()
		authHandler.Register(testMux)

		// Wrap webHandler with admin context injection for testing mode
		// Create a sub-mux that will handle /web/* routes with admin user context
		webMux := http.NewServeMux()
		webHandler.Register(webMux)
		wrappedWebMux := webHandler.WithAdminUser(adminUser, webMux)
		testMux.Handle("/web/", wrappedWebMux)

		testMux.HandleFunc("/healthz", healthzHandler)
		testMux.HandleFunc("/readyz", readyzHandler(a))
		testMux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), auth.UserIDKey, adminUser.ID)
			sseHandler(a)(w, r.WithContext(ctx))
		})

		// Testing server uses the same MCP bridge but injects admin user into context
		testMux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), auth.UserIDKey, adminUser.ID)
			mcpBridgeServer.Handler().ServeHTTP(w, r.WithContext(ctx))
		}))

		// Add v2 handler to test mux with admin context
		testMux.Handle("/mcp/v2", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), auth.UserIDKey, adminUser.ID)
			v2HandleWrapper(a)(w, r.WithContext(ctx))
		}))

		go func() {
			shared.Info("INSECURE TESTING SERVER started on :8081 (no auth, admin user)")
			if err := http.ListenAndServe(":8081", testMux); err != nil && err != http.ErrServerClosed {
				log.Printf("INSECURE TESTING SERVER error: %v", err)
			}
		}()
	}

	if err := http.ListenAndServe(":"+port, mux); err != nil {
		log.Fatal(err)
	}
}

// StartBackendRetryLoop runs in background, attempting to reconnect unavailable backends
func StartBackendRetryLoop(ctx context.Context, st *store.Store) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			shared.Info("Backend retry loop stopped")
			return
		case <-ticker.C:
			backends, err := st.GetBackendsNeedingRetry()
			if err != nil {
				shared.Warnf("Backend retry loop: failed to get backends needing retry: %v", err)
				continue
			}

			for _, backendID := range backends {
				shared.Infof("Backend retry: attempting reconnection for %s", backendID)
				// For now, just attempt a process spawn - if it succeeds, mark available
				// The actual tool fetching will happen on first use
				backend, err := st.GetBackend(backendID)
				if err != nil {
					shared.Warnf("Backend retry: failed to get backend %s: %v", backendID, err)
					continue
				}

				// Build a minimal env: system vars + backend static env.
				// We don't have a user context here, so we can't inject user tokens,
				// but the backend needs at least PATH and any static env to start.
				env := os.Environ()
				if backend.Env != "" && backend.Env != "{}" {
					var envMap map[string]string
					if err := json.Unmarshal([]byte(backend.Env), &envMap); err == nil {
						for k, v := range envMap {
							env = append(env, k+"="+v)
						}
					}
				}

				// Quick test spawn — only mark available on success.
				// Don't mark unavailable on failure because this probe lacks user
				// tokens; real requests handle marking unavailable when they fail.
				var result *poolmgr.ProbeResult
				if backend.Transport == "streamable_http" {
					headers := make(map[string]string)
					for _, kv := range env {
						if idx := strings.Index(kv, "="); idx > 0 {
							key := kv[:idx]
							if key != "PATH" && key != "HOME" && key != "USER" {
								headers[key] = kv[idx+1:]
							}
						}
					}
					result = poolmgr.ProbeHTTPBackend(backend.URL, headers, 30*time.Second)
				} else {
					result = poolmgr.ProbeBackend(backend.Command, env, 30*time.Second, backend.StdioFraming)
				}
				if result.Status == "ok" {
					shared.Infof("Backend retry: %s reconnected successfully", backendID)
					st.SetBackendAvailable(backendID)
				} else {
					shared.Debugf("Backend retry: %s probe failed (tokens may be required): %s", backendID, result.Message)
				}
			}
		}
	}
}

// resolveTemplatesForUser resolves {{...}} template expressions in an env map
// against the given user. Returns the resolved map (or the original if the user
// cannot be looked up or no templates are present).
func resolveTemplatesForUser(envMap map[string]string, userID string, st *store.Store) map[string]string {
	hasTmpl := false
	for _, v := range envMap {
		if strings.Contains(v, "{{") {
			hasTmpl = true
			break
		}
	}
	if !hasTmpl {
		return envMap
	}
	user, err := st.GetUser(userID)
	if err != nil {
		shared.Warnf("resolveTemplatesForUser: failed to get user %s: %v", userID, err)
		return envMap
	}
	resolved, err := muxer.ResolveEnvTemplates(envMap, user)
	if err != nil {
		shared.Warnf("resolveTemplatesForUser: template resolution failed for user %s: %v", userID, err)
		return envMap
	}
	return resolved
}
