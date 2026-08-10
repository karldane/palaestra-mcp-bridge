package poolmgr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mcp-bridge/mcp-bridge/enforcer"
	"github.com/mcp-bridge/mcp-bridge/shared"
)

// ---------- Backend health probing ----------

// ProbeResult holds the outcome of probing a backend command.
type ProbeResult struct {
	Status     string `json:"status"`  // "ok", "spawn_error", "handshake_error", "handshake_timeout"
	Message    string `json:"message"` // human-readable summary
	Stderr     string `json:"stderr"`  // captured stderr output
	DurationMs int64  `json:"duration_ms"`
}

// ProbeBackend spawns a temporary process with the given command, attempts
// the MCP initialize + notifications/initialized handshake, captures stderr,
// and returns a ProbeResult. The process is always killed before returning.
// The timeout controls how long to wait for the handshake response.
func ProbeBackend(command string, env []string, timeout time.Duration, stdioFraming string) *ProbeResult {
	start := time.Now()

	// Create a minimal pool for the response dispatcher (size 0, not added
	// to any manager).
	if stdioFraming == "" {
		stdioFraming = "newline"
	}
	pool := &Pool{
		Warm:            make(chan *ManagedProcess, 1),
		Spawning:        make(chan struct{}, 1),
		Command:         command,
		Env:             env,
		backoffDelay:    100 * time.Millisecond,
		pendingRequests: make(map[string]*PendingRequest),
		broadcastCh:     make(chan []byte, 100),
		BackendID:       "__probe__",
		lastUsed:        time.Now(),
		StdioFraming:    stdioFraming,
	}
	go pool.responseDispatcher()

	// Use spawnProcessRaw so we control stdout/stderr capture ourselves.
	proc, err := spawnProcessRaw(command, env)
	if err != nil {
		return &ProbeResult{
			Status:     "spawn_error",
			Message:    fmt.Sprintf("Failed to spawn: %v", err),
			DurationMs: time.Since(start).Nanoseconds() / 1e6,
		}
	}
	defer proc.Kill()

	// Capture stderr in the background.
	stderrBuf := &bytes.Buffer{}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, readErr := proc.Stderr.Read(buf)
			if n > 0 {
				stderrBuf.Write(buf[:n])
			}
			if readErr != nil {
				return
			}
		}
	}()

	// Capture stdout and broadcast to pool's response dispatcher.
	go captureStdout(pool, proc)

	// Attempt MCP handshake.
	initID := fmt.Sprintf("probe-%d", time.Now().UnixNano())

	initMsg := JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      initID,
		Method:  "initialize",
		Params: map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]interface{}{},
			"clientInfo": map[string]string{
				"name":    "mcp-bridge-probe",
				"version": "1.0.0",
			},
		},
	}

	initBody, _ := json.Marshal(initMsg)
	buf := new(bytes.Buffer)
	if compErr := json.Compact(buf, initBody); compErr != nil {
		buf.Write(initBody)
	}

	respCh := pool.RegisterRequest(initID)
	if stdioFraming == "content_length" {
		proc.Stdin.Write([]byte(formatMCPPacket(buf.String())))
	} else {
		buf.WriteByte('\n')
		proc.Stdin.Write(buf.Bytes())
	}

	select {
	case resp, ok := <-respCh:
		pool.UnregisterRequest(initID)
		if !ok || len(resp) == 0 {
			// Give stderr a moment to flush.
			time.Sleep(50 * time.Millisecond)
			return &ProbeResult{
				Status:     "handshake_error",
				Message:    "Initialize response channel closed with no data",
				Stderr:     stderrBuf.String(),
				DurationMs: time.Since(start).Nanoseconds() / 1e6,
			}
		}

		// Send notifications/initialized.
		notifMsg := JSONRPCMessage{
			JSONRPC: "2.0",
			Method:  "notifications/initialized",
		}
		notifBody, _ := json.Marshal(notifMsg)
		buf.Reset()
		if compErr := json.Compact(buf, notifBody); compErr != nil {
			buf.Write(notifBody)
		}
		if stdioFraming == "content_length" {
			proc.Stdin.Write([]byte(formatMCPPacket(buf.String())))
		} else {
			buf.WriteByte('\n')
			proc.Stdin.Write(buf.Bytes())
		}

		// Give stderr a moment to flush.
		time.Sleep(50 * time.Millisecond)

		return &ProbeResult{
			Status:     "ok",
			Message:    "MCP handshake succeeded",
			Stderr:     stderrBuf.String(),
			DurationMs: time.Since(start).Nanoseconds() / 1e6,
		}
	case <-time.After(timeout):
		pool.UnregisterRequest(initID)
		time.Sleep(50 * time.Millisecond)
		return &ProbeResult{
			Status:     "handshake_timeout",
			Message:    fmt.Sprintf("No initialize response within %s", timeout),
			Stderr:     stderrBuf.String(),
			DurationMs: time.Since(start).Nanoseconds() / 1e6,
		}
	}
}

// ScanBackendTools spawns a backend, performs MCP handshake, calls tools/list,
// and returns the raw JSON-RPC response containing the tools array.
// This is used by the enforcer scanner to extract self-reported EnforcerProfile data.
func ScanBackendTools(command string, env []string, timeout time.Duration, stdioFraming string) ([]byte, error) {
	if stdioFraming == "" {
		stdioFraming = "newline"
	}
	pool := &Pool{
		Warm:            make(chan *ManagedProcess, 1),
		Spawning:        make(chan struct{}, 1),
		Command:         command,
		Env:             env,
		backoffDelay:    100 * time.Millisecond,
		pendingRequests: make(map[string]*PendingRequest),
		broadcastCh:     make(chan []byte, 100),
		BackendID:       "__scan__",
		lastUsed:        time.Now(),
		StdioFraming:    stdioFraming,
	}
	go pool.responseDispatcher()

	proc, err := spawnProcessRaw(command, env)
	if err != nil {
		return nil, fmt.Errorf("spawn error: %w", err)
	}
	defer proc.Kill()

	go captureStdout(pool, proc)

	initID := fmt.Sprintf("scan-%d", time.Now().UnixNano())
	initMsg := JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      initID,
		Method:  "initialize",
		Params: map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]interface{}{},
			"clientInfo": map[string]string{
				"name":    "mcp-bridge-scan",
				"version": "1.0.0",
			},
		},
	}

	initBody, _ := json.Marshal(initMsg)
	buf := new(bytes.Buffer)
	if compErr := json.Compact(buf, initBody); compErr != nil {
		buf.Write(initBody)
	}

	respCh := pool.RegisterRequest(initID)
	if stdioFraming == "content_length" {
		proc.Stdin.Write([]byte(formatMCPPacket(buf.String())))
	} else {
		buf.WriteByte('\n')
		proc.Stdin.Write(buf.Bytes())
	}

	select {
	case _, ok := <-respCh:
		pool.UnregisterRequest(initID)
		if !ok {
			return nil, fmt.Errorf("initialize failed: channel closed")
		}
	case <-time.After(timeout):
		pool.UnregisterRequest(initID)
		return nil, fmt.Errorf("initialize timeout after %s", timeout)
	}

	notifMsg := JSONRPCMessage{
		JSONRPC: "2.0",
		Method:  "notifications/initialized",
	}
	notifBody, _ := json.Marshal(notifMsg)
	buf.Reset()
	if compErr := json.Compact(buf, notifBody); compErr != nil {
		buf.Write(notifBody)
	}
	if stdioFraming == "content_length" {
		proc.Stdin.Write([]byte(formatMCPPacket(buf.String())))
	} else {
		buf.WriteByte('\n')
		proc.Stdin.Write(buf.Bytes())
	}

	time.Sleep(100 * time.Millisecond)

	toolsID := fmt.Sprintf("scan-tools-%d", time.Now().UnixNano())
	toolsMsg := JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      toolsID,
		Method:  "tools/list",
		Params:  map[string]interface{}{},
	}

	toolsBody, _ := json.Marshal(toolsMsg)
	buf.Reset()
	if compErr := json.Compact(buf, toolsBody); compErr != nil {
		buf.Write(toolsBody)
	}

	toolsCh := pool.RegisterRequest(toolsID)
	if stdioFraming == "content_length" {
		proc.Stdin.Write([]byte(formatMCPPacket(buf.String())))
	} else {
		buf.WriteByte('\n')
		proc.Stdin.Write(buf.Bytes())
	}

	select {
	case resp, ok := <-toolsCh:
		pool.UnregisterRequest(toolsID)
		if !ok || len(resp) == 0 {
			return nil, fmt.Errorf("tools/list: no response")
		}
		return resp, nil
	case <-time.After(timeout):
		pool.UnregisterRequest(toolsID)
		return nil, fmt.Errorf("tools/list timeout after %s", timeout)
	}
}

// ProbeHTTPBackend connects to a remote Streamable HTTP MCP server, attempts
// the MCP initialize + notifications/initialized handshake, and returns a
// ProbeResult. Used by the admin "Test" button for streamable_http backends.
func ProbeHTTPBackend(url string, headers map[string]string, timeout time.Duration) *ProbeResult {
	start := time.Now()

	t, err := transport.NewStreamableHTTP(url,
		transport.WithHTTPHeaders(headers),
		transport.WithHTTPTimeout(timeout),
	)
	if err != nil {
		return &ProbeResult{
			Status:     "spawn_error",
			Message:    fmt.Sprintf("Failed to create transport: %v", err),
			DurationMs: time.Since(start).Nanoseconds() / 1e6,
		}
	}
	t.SetProtocolVersion(protocolVersion)
	defer t.Close()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := t.Start(ctx); err != nil {
		return &ProbeResult{
			Status:     "spawn_error",
			Message:    fmt.Sprintf("Failed to start transport: %v", err),
			DurationMs: time.Since(start).Nanoseconds() / 1e6,
		}
	}

	req := transport.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      mcp.NewRequestId(fmt.Sprintf("probe-%d", time.Now().UnixNano())),
		Method:  "initialize",
		Params: map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]interface{}{},
			"clientInfo": map[string]string{
				"name":    "mcp-bridge-probe",
				"version": "1.0.0",
			},
		},
	}

	resp, err := t.SendRequest(ctx, req)
	if err != nil {
		return &ProbeResult{
			Status:     "handshake_error",
			Message:    fmt.Sprintf("Initialize failed: %v", err),
			DurationMs: time.Since(start).Nanoseconds() / 1e6,
		}
	}
	if resp.Error != nil {
		return &ProbeResult{
			Status:     "handshake_error",
			Message:    fmt.Sprintf("Initialize error: %s", resp.Error.Message),
			DurationMs: time.Since(start).Nanoseconds() / 1e6,
		}
	}

	notif := mcp.JSONRPCNotification{
		JSONRPC: "2.0",
		Notification: mcp.Notification{
			Method: "notifications/initialized",
		},
	}
	if err := t.SendNotification(ctx, notif); err != nil {
		shared.Warnf("ProbeHTTPBackend: SendNotification failed: %v", err)
	}

	return &ProbeResult{
		Status:     "ok",
		Message:    "MCP handshake succeeded",
		DurationMs: time.Since(start).Nanoseconds() / 1e6,
	}
}

// ScanHTTPBackendTools connects to a remote Streamable HTTP MCP server,
// performs the MCP handshake, calls tools/list, and returns the raw JSON-RPC
// response. Used by the enforcer scanner for streamable_http backends.
func ScanHTTPBackendTools(url string, headers map[string]string, timeout time.Duration) ([]byte, error) {
	t, err := transport.NewStreamableHTTP(url,
		transport.WithHTTPHeaders(headers),
		transport.WithHTTPTimeout(timeout),
	)
	if err != nil {
		return nil, fmt.Errorf("create transport: %w", err)
	}
	t.SetProtocolVersion(protocolVersion)
	defer t.Close()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := t.Start(ctx); err != nil {
		return nil, fmt.Errorf("start transport: %w", err)
	}

	initReq := transport.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      mcp.NewRequestId(fmt.Sprintf("scan-%d", time.Now().UnixNano())),
		Method:  "initialize",
		Params: map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]interface{}{},
			"clientInfo": map[string]string{
				"name":    "mcp-bridge-scan",
				"version": "1.0.0",
			},
		},
	}
	if _, err := t.SendRequest(ctx, initReq); err != nil {
		return nil, fmt.Errorf("initialize failed: %w", err)
	}

	notif := mcp.JSONRPCNotification{
		JSONRPC: "2.0",
		Notification: mcp.Notification{
			Method: "notifications/initialized",
		},
	}
	if err := t.SendNotification(ctx, notif); err != nil {
		shared.Warnf("ScanHTTPBackendTools: SendNotification failed: %v", err)
	}

	toolsReq := transport.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      mcp.NewRequestId(fmt.Sprintf("scan-tools-%d", time.Now().UnixNano())),
		Method:  "tools/list",
		Params:  map[string]interface{}{},
	}
	resp, err := t.SendRequest(ctx, toolsReq)
	if err != nil {
		return nil, fmt.Errorf("tools/list failed: %w", err)
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("tools/list error: %s", resp.Error.Message)
	}

	return json.Marshal(resp)
}

// ScanModeOutput is the JSON structure returned by --scan-mode
type ScanModeOutput struct {
	Name    string     `json:"name"`
	Version string     `json:"version"`
	Tools   []ScanTool `json:"tools"`
	Error   string     `json:"error,omitempty"`
}

// ScanTool represents a tool in scan mode output
type ScanTool struct {
	Name        string                                 `json:"name"`
	Description string                                 `json:"description"`
	Profile     *enforcer.EnforcerProfileFromFramework `json:"profile,omitempty"`
}

// ScanBackendToolsScanMode runs the backend with --scan-mode flag and returns
// the JSON output containing tool definitions with self-reported profiles.
// This is faster than the full MCP handshake for self-reporting backends.
func ScanBackendToolsScanMode(command string, env []string, timeout time.Duration) (*ScanModeOutput, error) {
	// Add --scan flag to command
	scanCmd := command
	if !strings.Contains(command, " --scan") && !strings.Contains(command, " --scan-mode") {
		scanCmd = command + " --scan"
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", scanCmd)
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("scan timeout after %s", timeout)
		}
		return nil, fmt.Errorf("scan error: %w - stderr: %s", err, stderr.String())
	}

	var output ScanModeOutput
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
		return nil, fmt.Errorf("failed to parse scan output: %w - stdout: %s", err, stdout.String())
	}

	if output.Error != "" {
		return nil, fmt.Errorf("backend scan error: %s", output.Error)
	}

	return &output, nil
}
