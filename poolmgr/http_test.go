package poolmgr

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// newTestHTTPMCPServer spins up an in-process Streamable HTTP MCP server with
// a single "echo" tool. It returns the base URL and a handler that records
// received headers so tests can assert header injection.
func newTestHTTPMCPServer(t *testing.T) (string, *httptest.Server, *atomic.Value) {
	t.Helper()

	mcpServer := server.NewMCPServer("test-http-mcp", "1.0.0",
		server.WithToolCapabilities(true))

	echoTool := mcp.NewTool("echo",
		mcp.WithDescription("echoes back the message"),
		mcp.WithString("message", mcp.Required(), mcp.Description("message to echo")),
	)
	mcpServer.AddTool(echoTool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		msg := req.GetString("message", "")
		return mcp.NewToolResultText(msg), nil
	})

	streamable := server.NewStreamableHTTPServer(mcpServer,
		server.WithStateLess(true),
		server.WithEndpointPath("/mcp"),
	)

	var headers atomic.Value
	headers.Store(http.Header{})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			headers.Store(r.Header.Clone())
		}
		streamable.ServeHTTP(w, r)
	}))

	return ts.URL + "/mcp", ts, &headers
}

func TestHTTPBackend_PoolRoundTrip(t *testing.T) {
	url, ts, _ := newTestHTTPMCPServer(t)
	defer ts.Close()

	env := []string{
		"PATH=/usr/bin",
		"HOME=/home/user",
		"USER=testuser",
		"api-key=NR_TEST_KEY",
		"include-tags=discovery",
	}

	pool := NewPoolWithHTTP("newrelic", url, env, BuildHeadersFromEnv(env))
	defer pool.Shutdown()

	if !pool.WaitForWarm(10 * time.Second) {
		t.Fatal("timeout waiting for warm HTTP process")
	}

	proc, err := pool.GetWarmWithRetry(10 * time.Second)
	if err != nil {
		t.Fatalf("GetWarmWithRetry failed: %v", err)
	}

	// tools/list
	listID := fmt.Sprintf("list-%d", time.Now().UnixNano())
	respCh := pool.RegisterRequest(listID)
	reqBody := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/list"}`, listID))
	proc.Stdin.Write(reqBody)

	select {
	case resp := <-respCh:
		pool.UnregisterRequest(listID)
		var msg JSONRPCResponse
		if err := json.Unmarshal(resp, &msg); err != nil {
			t.Fatalf("unmarshal tools/list response: %v", err)
		}
		var result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(msg.Result, &result); err != nil {
			t.Fatalf("unmarshal tools/list result: %v", err)
		}
		if len(result.Tools) != 1 || result.Tools[0].Name != "echo" {
			t.Errorf("expected [echo] tools, got %+v", result.Tools)
		}
	case <-time.After(5 * time.Second):
		pool.UnregisterRequest(listID)
		t.Fatal("timeout waiting for tools/list response")
	}

	// tools/call
	callID := fmt.Sprintf("call-%d", time.Now().UnixNano())
	respCh = pool.RegisterRequest(callID)
	callBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hello over http"}}}`, callID)
	proc.Stdin.Write([]byte(callBody))

	select {
	case resp := <-respCh:
		pool.UnregisterRequest(callID)
		var msg JSONRPCResponse
		if err := json.Unmarshal(resp, &msg); err != nil {
			t.Fatalf("unmarshal tools/call response: %v", err)
		}
		var result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(msg.Result, &result); err != nil {
			t.Fatalf("unmarshal tools/call result: %v", err)
		}
		if len(result.Content) != 1 || result.Content[0].Text != "hello over http" {
			t.Errorf("expected echo text, got %+v", result.Content)
		}
	case <-time.After(5 * time.Second):
		pool.UnregisterRequest(callID)
		t.Fatal("timeout waiting for tools/call response")
	}

	pool.ReleaseWarm(proc)
}

func TestHTTPBackend_HeaderInjection(t *testing.T) {
	url, ts, headers := newTestHTTPMCPServer(t)
	defer ts.Close()

	env := []string{
		"PATH=/usr/bin",
		"HOME=/home/user",
		"USER=testuser",
		"api-key=NR_TEST_KEY",
		"include-tags=discovery",
	}

	pool := NewPoolWithHTTP("newrelic", url, env, BuildHeadersFromEnv(env))
	defer pool.Shutdown()

	if !pool.WaitForWarm(10 * time.Second) {
		t.Fatal("timeout waiting for warm HTTP process")
	}

	proc, err := pool.GetWarmWithRetry(10 * time.Second)
	if err != nil {
		t.Fatalf("GetWarmWithRetry failed: %v", err)
	}

	reqID := fmt.Sprintf("ping-%d", time.Now().UnixNano())
	respCh := pool.RegisterRequest(reqID)
	proc.Stdin.Write([]byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"ping"}`, reqID)))

	select {
	case <-respCh:
		pool.UnregisterRequest(reqID)
	case <-time.After(5 * time.Second):
		pool.UnregisterRequest(reqID)
		t.Fatal("timeout waiting for ping response")
	}

	// The handshake (initialize) and ping requests should both carry headers.
	// Assert on the most recent POST recorded.
	got := headers.Load().(http.Header)
	if v := got["Api-Key"]; len(v) != 1 || v[0] != "NR_TEST_KEY" {
		t.Errorf("expected api-key header, got %v", got["Api-Key"])
	}
	if v := got["Include-Tags"]; len(v) != 1 || v[0] != "discovery" {
		t.Errorf("expected include-tags header, got %v", got["Include-Tags"])
	}
	// PATH/HOME/USER must never leak as headers.
	if v, ok := got["Path"]; ok {
		t.Errorf("PATH leaked as header: %v", v)
	}
	if v, ok := got["User"]; ok {
		t.Errorf("USER leaked as header: %v", v)
	}

	pool.ReleaseWarm(proc)
}

func TestHTTPBackend_ErrorResponse(t *testing.T) {
	// Point at a closed server - connection refused should yield a synthesized
	// error response rather than hanging.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := ts.URL + "/mcp"
	ts.Close()

	pool := NewPoolWithHTTP("dead", url, nil, nil)
	defer pool.Shutdown()

	proc, err := pool.GetWarmWithRetry(3 * time.Second)
	if err != nil {
		// Pool may become unavailable after spawn failures; acceptable.
		t.Logf("pool unavailable (expected): %v", err)
		return
	}
	defer func() {
		if proc != nil {
			pool.ReleaseWarm(proc)
		}
	}()

	reqID := fmt.Sprintf("req-%d", time.Now().UnixNano())
	respCh := pool.RegisterRequest(reqID)
	proc.Stdin.Write([]byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"ping"}`, reqID)))

	select {
	case resp := <-respCh:
		pool.UnregisterRequest(reqID)
		var msg JSONRPCResponse
		if err := json.Unmarshal(resp, &msg); err != nil {
			t.Fatalf("unmarshal error response: %v", err)
		}
		if msg.Error == nil {
			t.Error("expected synthesized error response")
		}
	case <-time.After(5 * time.Second):
		pool.UnregisterRequest(reqID)
		t.Fatal("timeout waiting for synthesized error response")
	}
}

func TestBuildHeadersFromEnv_ExcludesSystemVars(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"HOME=/home/x",
		"USER=alice",
		"api-key=KEY1",
		"SOME_OTHER=value",
	}
	headers := BuildHeadersFromEnv(env)
	if len(headers) != 2 {
		t.Fatalf("expected 2 headers, got %d: %v", len(headers), headers)
	}
	if headers["api-key"] != "KEY1" {
		t.Errorf("expected api-key header, got %v", headers)
	}
	if headers["SOME_OTHER"] != "value" {
		t.Errorf("expected SOME_OTHER header, got %v", headers)
	}
	for _, k := range []string{"PATH", "HOME", "USER"} {
		if _, ok := headers[k]; ok {
			t.Errorf("system var %s leaked into headers", k)
		}
	}
}

func TestHTTPBackend_IsHTTPAndKill(t *testing.T) {
	url, ts, _ := newTestHTTPMCPServer(t)
	defer ts.Close()

	pool := NewPoolWithHTTP("newrelic", url, nil, nil)
	defer pool.Shutdown()

	if !pool.WaitForWarm(10 * time.Second) {
		t.Fatal("timeout waiting for warm HTTP process")
	}

	proc := pool.TryAcquireWarm()
	if proc == nil {
		t.Fatal("expected warm HTTP process")
	}
	if !proc.IsHTTP() {
		t.Error("expected IsHTTP() == true")
	}
	if !proc.IsAlive() {
		t.Error("expected HTTP process to be alive")
	}
	if mem, err := proc.GetMemoryUsage(); err != nil || mem != 0 {
		t.Errorf("expected 0 memory for HTTP process, got %d, %v", mem, err)
	}

	proc.Kill()
	if proc.IsAlive() {
		t.Error("expected HTTP process to be dead after Kill")
	}

	pool.ReleaseWarm(proc)
}

func TestHTTPBackend_InitNotificationSent(t *testing.T) {
	url, ts, _ := newTestHTTPMCPServer(t)
	defer ts.Close()

	pool := NewPoolWithHTTP("newrelic", url, nil, nil)
	defer pool.Shutdown()

	if !pool.WaitForWarm(10 * time.Second) {
		t.Fatal("timeout waiting for warm HTTP process")
	}
	if pool.Instructions == "" {
		t.Log("no instructions returned (ok)")
	}
	if pool.GetWarmCount() != 1 {
		t.Errorf("expected 1 warm HTTP process, got %d", pool.GetWarmCount())
	}
	_ = strings.TrimSpace
}

func TestProbeHTTPBackend_Success(t *testing.T) {
	url, ts, _ := newTestHTTPMCPServer(t)
	defer ts.Close()

	headers := map[string]string{"api-key": "NR_TEST"}
	result := ProbeHTTPBackend(url, headers, 5*time.Second)
	if result.Status != "ok" {
		t.Fatalf("expected ok, got status=%s message=%s", result.Status, result.Message)
	}
	if result.DurationMs < 0 {
		t.Errorf("expected non-negative duration, got %d", result.DurationMs)
	}
}

func TestProbeHTTPBackend_Unreachable(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := ts.URL + "/mcp"
	ts.Close()

	result := ProbeHTTPBackend(url, nil, 2*time.Second)
	if result.Status == "ok" {
		t.Fatalf("expected non-ok status for unreachable server, got %s", result.Status)
	}
	if result.Message == "" {
		t.Error("expected a failure message")
	}
}

func TestScanHTTPBackendTools(t *testing.T) {
	url, ts, _ := newTestHTTPMCPServer(t)
	defer ts.Close()

	raw, err := ScanHTTPBackendTools(url, nil, 5*time.Second)
	if err != nil {
		t.Fatalf("ScanHTTPBackendTools failed: %v", err)
	}

	var resp JSONRPCResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal scan response: %v", err)
	}
	var result struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatalf("unmarshal tools: %v", err)
	}
	if len(result.Tools) != 1 || result.Tools[0].Name != "echo" {
		t.Errorf("expected [echo] tool, got %+v", result.Tools)
	}
}

func TestScanHTTPBackendTools_Errors(t *testing.T) {
	// Invalid URL -> transport creation error.
	if _, err := ScanHTTPBackendTools("://bad-url", nil, time.Second); err == nil {
		t.Error("expected error for invalid URL")
	}

	// Unreachable server -> initialize error.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := ts.URL + "/mcp"
	ts.Close()
	if _, err := ScanHTTPBackendTools(url, nil, time.Second); err == nil {
		t.Error("expected error for unreachable server")
	}
}
