package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mcp-bridge/mcp-bridge/store"
)

func TestAdminRateLimits_RendersBackendConfigurations(t *testing.T) {
	h, st, cleanup := testHandlerWithEnforcerSetup(t)
	defer cleanup()

	admin := seedAdmin(t, st)
	if err := st.CreateBackend(&store.Backend{ID: "atlassian", Enabled: true}); err != nil {
		t.Fatalf("CreateBackend: %v", err)
	}
	rateLimits := NewRateLimitHandler(h.Enforcer, h.Templates, h.Store)
	req := httptest.NewRequest(http.MethodGet, "/web/admin/ratelimits", nil)
	req = req.WithContext(context.WithValue(req.Context(), userContextKey, admin))
	rr := httptest.NewRecorder()
	rateLimits.ListRateLimits(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "atlassian") {
		t.Fatal("expected Atlassian backend configuration to be rendered")
	}
	if !strings.Contains(body, "100 tokens") || !strings.Contains(body, "20/min") {
		t.Fatal("expected Atlassian default risk limits to be rendered")
	}
}

func TestAdminRateLimits_UpdatePersistsConfiguration(t *testing.T) {
	h, st, cleanup := testHandlerWithEnforcerSetup(t)
	defer cleanup()

	admin := seedAdmin(t, st)
	if err := st.CreateBackend(&store.Backend{ID: "atlassian", Enabled: true}); err != nil {
		t.Fatalf("CreateBackend: %v", err)
	}
	rateLimits := NewRateLimitHandler(h.Enforcer, h.Templates, h.Store)
	req := httptest.NewRequest(http.MethodPost, "/web/admin/ratelimits/config",
		strings.NewReader("backend_id=atlassian&risk_capacity=180&risk_refill=36&resource_capacity=200&resource_refill=40"))
	req = req.WithContext(context.WithValue(req.Context(), userContextKey, admin))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	rateLimits.UpdateRateLimitConfig(rr, req)

	if rr.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", rr.Code)
	}

	es := store.NewEnforcerStore(st.DB())
	configs, err := es.ListRateLimitBucketConfigs()
	if err != nil {
		t.Fatalf("ListRateLimitBucketConfigs: %v", err)
	}
	foundRisk := false
	for _, config := range configs {
		if config.BackendID == "atlassian" && config.BucketType == "risk" {
			foundRisk = true
			if config.Capacity != 180 || config.RefillRate != 36 {
				t.Fatalf("unexpected persisted config: %+v", config)
			}
		}
	}
	if !foundRisk {
		t.Fatal("expected persisted Atlassian risk configuration")
	}
}
