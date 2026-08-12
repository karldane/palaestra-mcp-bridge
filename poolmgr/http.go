package poolmgr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mcp-bridge/mcp-bridge/shared"
)

// httpRequestTimeout bounds each outbound HTTP request to a remote MCP server.
const httpRequestTimeout = 60 * time.Second

// httpProcessStdin is the synthetic stdin for a ManagedProcess representing a
// remote Streamable HTTP MCP server. Each Write performs the corresponding
// HTTP request and routes the response back through the pool's broadcast
// channel so the existing responseDispatcher can correlate it by request ID.
type httpProcessStdin struct {
	pool      *Pool
	transport transport.Interface
}

func (h *httpProcessStdin) Write(p []byte) (int, error) {
	body := bytes.TrimRight(p, "\r\n")
	if len(body) == 0 {
		return len(p), nil
	}

	var req transport.JSONRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		shared.Errorf("http backend %s: failed to parse JSON-RPC request: %v", h.pool.BackendID, err)
		return 0, fmt.Errorf("http backend: invalid JSON-RPC request: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), httpRequestTimeout)
	defer cancel()

	// Notifications carry no request ID — send via SendNotification.
	if req.ID.IsNil() {
		notif := mcp.JSONRPCNotification{
			JSONRPC: req.JSONRPC,
			Notification: mcp.Notification{
				Method: req.Method,
			},
		}
		if err := h.transport.SendNotification(ctx, notif); err != nil {
			shared.Errorf("http backend %s: SendNotification %s failed: %v", h.pool.BackendID, req.Method, err)
		}
		return len(p), nil
	}

	resp, err := h.transport.SendRequest(ctx, req)
	if err != nil {
		shared.Errorf("http backend %s: SendRequest %s failed: %v", h.pool.BackendID, req.Method, err)
		// Push a synthesized error response so the waiting caller doesn't hang.
		errBody, _ := json.Marshal(map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      req.ID.Value(),
			"error":   map[string]interface{}{"code": -32000, "message": err.Error()},
		})
		h.pool.BroadcastToSSE(errBody)
		return len(p), nil
	}

	respBytes, err := json.Marshal(resp)
	if err != nil {
		return 0, fmt.Errorf("http backend %s: marshal response: %w", h.pool.BackendID, err)
	}
	h.pool.BroadcastToSSE(respBytes)
	return len(p), nil
}

func (h *httpProcessStdin) Close() error {
	return h.transport.Close()
}

// BuildHeadersFromEnv converts the per-user env (which contains user tokens
// mapped through env_mappings plus static systemwide backend env) into HTTP
// headers. The system env vars injected by BuildEnvForUser (PATH/HOME/USER)
// are excluded — they are never meaningful as HTTP headers.
func BuildHeadersFromEnv(env []string) map[string]string {
	headers := make(map[string]string)
	for _, kv := range env {
		idx := strings.Index(kv, "=")
		if idx <= 0 {
			continue
		}
		key := kv[:idx]
		if key == "PATH" || key == "HOME" || key == "USER" {
			continue
		}
		headers[key] = kv[idx+1:]
	}
	return headers
}

// spawnHTTPProcessFn is an indirection over spawnHTTPProcess so tests can
// inject stuck/failing spawns to exercise pool shutdown and GC paths. It is an
// atomic pointer so tests can swap it in/out without racing in-flight spawns.
var spawnHTTPProcessFn atomic.Pointer[spawnHTTPProcessFunc]

type spawnHTTPProcessFunc = func(*Pool) (*ManagedProcess, error)

func init() {
	fn := spawnHTTPProcess
	spawnHTTPProcessFn.Store(&fn)
}

func callSpawnHTTPProcess(pool *Pool) (*ManagedProcess, error) {
	fn := spawnHTTPProcessFn.Load()
	if fn == nil {
		return spawnHTTPProcess(pool)
	}
	return (*fn)(pool)
}

// spawnHTTPProcess creates a synthetic ManagedProcess backed by a Streamable
// HTTP transport to a remote MCP server. Requests written to the process stdin
// are sent over HTTP; responses are correlated by the existing dispatcher.
func spawnHTTPProcess(pool *Pool) (*ManagedProcess, error) {
	if pool.URL == "" {
		return nil, fmt.Errorf("streamable_http backend %s has no URL configured", pool.BackendID)
	}

	headers := BuildHeadersFromEnv(pool.Env)

	httpTransport, err := transport.NewStreamableHTTP(pool.URL,
		transport.WithHTTPHeaders(headers),
		transport.WithHTTPTimeout(httpRequestTimeout),
	)
	if err != nil {
		return nil, fmt.Errorf("create streamable http transport: %w", err)
	}

	// Advertise the MCP protocol version we speak in the initialize header.
	httpTransport.SetProtocolVersion(protocolVersion)

	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	if err := httpTransport.Start(ctx); err != nil {
		httpTransport.Close()
		return nil, fmt.Errorf("start streamable http transport: %w", err)
	}

	proc := &ManagedProcess{
		LineChan:  make(chan []byte, 100),
		isWarm:    true,
		BackendID: pool.BackendID,
		transport: httpTransport,
		closed:    make(chan struct{}),
	}
	proc.Stdin = &httpProcessStdin{pool: pool, transport: httpTransport}
	proc.Stdout = io.NopCloser(strings.NewReader(""))
	proc.Stderr = io.NopCloser(strings.NewReader(""))

	return proc, nil
}

// IsHTTP reports whether this ManagedProcess represents a remote HTTP backend
// rather than a spawned child process.
func (m *ManagedProcess) IsHTTP() bool {
	return m.transport != nil
}
