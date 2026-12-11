package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mcp-bridge/mcp-bridge/enforcer"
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

func TestCalculateRateLimitEffect_ShowsChargesAndBucketCapacity(t *testing.T) {
	effect := calculateRateLimitEffect("medium", "write", 5, enforcer.RateLimitConfigDisplay{
		BackendID: "atlassian", RiskCapacity: 100, ResCapacity: 200,
	})

	if effect.RiskCharge != 10 || effect.ResourceCharge != 5 {
		t.Fatalf("unexpected charges: %+v", effect)
	}
	if effect.RiskCapacity != 100 || effect.ResourceCapacity != 200 {
		t.Fatalf("unexpected capacities: %+v", effect)
	}
}

func TestOverrideCreateHandlerPersistsSubmittedRateLimitCost(t *testing.T) {
	h, st, cleanup := testHandlerWithEnforcerSetup(t)
	defer cleanup()

	handler := NewEnforcerHandler(h.Enforcer, h.Templates, h.Store)
	req := httptest.NewRequest(http.MethodPost, "/web/admin/enforcer/profiles/override/create",
		strings.NewReader("tool_name=atlassian_update_issue&backend_id=atlassian&risk_level=medium&impact_scope=write&resource_cost=7"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	handler.OverrideCreateHandler(rr, req)

	if rr.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", rr.Code)
	}
	overrides, err := store.NewEnforcerStore(st.DB()).ListOverrides()
	if err != nil {
		t.Fatalf("ListOverrides: %v", err)
	}
	if len(overrides) != 1 || overrides[0].ResourceCost != 7 {
		t.Fatalf("expected persisted resource cost 7, got %+v", overrides)
	}
}

func TestOverridesPage_EditPrefillsAndListsBackends(t *testing.T) {
	h, st, cleanup := testHandlerWithEnforcerSetup(t)
	defer cleanup()
	if err := st.CreateBackend(&store.Backend{ID: "atlassian", Enabled: true}); err != nil {
		t.Fatalf("CreateBackend: %v", err)
	}

	handler := NewEnforcerHandler(h.Enforcer, h.Templates, h.Store)
	createReq := httptest.NewRequest(http.MethodPost, "/web/admin/enforcer/profiles/override/create",
		strings.NewReader("tool_name=atlassian_jira_create_issue&backend_id=atlassian&risk_level=medium&impact_scope=write&resource_cost=2"))
	createReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	createRR := httptest.NewRecorder()
	handler.OverrideCreateHandler(createRR, createReq)

	getReq := httptest.NewRequest(http.MethodGet,
		"/web/admin/enforcer/profiles/overrides?tool_name=atlassian_jira_create_issue&backend_id=atlassian", nil)
	getRR := httptest.NewRecorder()
	handler.OverridesPageHandler(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", getRR.Code)
	}
	body := getRR.Body.String()
	for _, want := range []string{
		"Edit Override",
		`<option value="atlassian" selected>atlassian</option>`,
		`value="2"`,
		"Save Override",
		"btn btn-sm btn-secondary",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected override edit page to contain %q", want)
		}
	}
}
