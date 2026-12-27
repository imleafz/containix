package server_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/server"
)

// recordingAuditService 记录页面/片段/API 对同一 api.AuditService 的调用，
// 证明三个入口共享 service 与授权路径（issue #60）。
type recordingAuditService struct {
	mu         sync.Mutex
	listCalls  []audit.QueryFilter
	getCalls   []string
	actorIDs   []string
	actionsHit int
}

func (s *recordingAuditService) List(_ context.Context, filter audit.QueryFilter, principal httpx.Principal) (audit.ListData, *core.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listCalls = append(s.listCalls, filter)
	s.actorIDs = append(s.actorIDs, principal.ActorID)
	return audit.ListData{
		Items:      []audit.LogDTO{},
		Pagination: core.NewCursorPagination(filter.Limit, ""),
	}, nil
}

func (s *recordingAuditService) Get(_ context.Context, id string) (audit.LogDTO, *core.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls = append(s.getCalls, id)
	return audit.LogDTO{
		ID: id, ChainID: "chain-shared", ChainSeq: 1,
		PrevHash: audit.GenesisPrevHash, RowHash: strings.Repeat("a", 64),
		Action: string(audit.ActionSettingsUpdated), Severity: audit.SeverityWarning,
		Outcome: audit.OutcomeSuccess, ActorType: audit.ActorUser,
		ResourceType: string(audit.ResourceSettings), ResourceID: "1",
		Details: map[string]any{"note": "ok"}, RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a20",
	}, nil
}

func (s *recordingAuditService) Actions() audit.ActionsData {
	s.mu.Lock()
	s.actionsHit++
	s.mu.Unlock()
	return audit.ActionsData{Items: nil}
}

func (s *recordingAuditService) ResourceTypes() audit.ResourceTypesData {
	return audit.ResourceTypesData{Items: nil}
}

func (s *recordingAuditService) Export(context.Context, audit.QueryFilter, string) (audit.ExportResult, *core.Error) {
	return audit.ExportResult{}, nil
}

func (s *recordingAuditService) snapshot() ([]audit.QueryFilter, []string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.QueryFilter(nil), s.listCalls...), append([]string(nil), s.getCalls...), append([]string(nil), s.actorIDs...)
}

func TestPageFragmentAndAPIUseSameAuditServiceAndAuthorizationPath(t *testing.T) {
	rec := &recordingAuditService{}
	h, err := server.NewHandler(uiConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithAuditService(rec),
		server.WithGateServices(httpx.GateServices{
			Authenticator: auditStubAuth(),
			Authorizer:    auditStubAuthorizer{},
		}),
	)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// operator 有 audit:read：API、整页、htmx 片段命中同一 service.List 与同一过滤/主体。
	apiRec := auditPageReq(h, http.MethodGet, "/api/v1/audit?limit=5&outcome=denied", "operator", nil)
	if apiRec.Code != http.StatusOK || !strings.HasPrefix(apiRec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("API audit list = %d ct=%q body=%s", apiRec.Code, apiRec.Header().Get("Content-Type"), apiRec.Body.String())
	}
	var env core.Envelope
	if err := json.Unmarshal(apiRec.Body.Bytes(), &env); err != nil || !env.Success {
		t.Fatalf("API audit envelope invalid: %v body=%s", err, apiRec.Body.String())
	}
	pageRec := auditPageReq(h, http.MethodGet, "/audit-logs?limit=5&outcome=denied", "operator", nil)
	if pageRec.Code != http.StatusOK || !strings.Contains(pageRec.Body.String(), "<!doctype html>") {
		t.Fatalf("page audit list = %d body=%s", pageRec.Code, pageRec.Body.String())
	}
	partialRec := auditPageReq(h, http.MethodGet, "/audit-logs?limit=5&outcome=denied", "operator", map[string]string{
		"HX-Request": "true", "HX-Request-Type": "partial",
	})
	if partialRec.Code != http.StatusOK || strings.Contains(partialRec.Body.String(), "<!doctype html>") {
		t.Fatalf("partial audit fragment = %d body=%s", partialRec.Code, partialRec.Body.String())
	}
	listCalls, getCalls, actors := rec.snapshot()
	if len(listCalls) != 3 || len(getCalls) != 0 {
		t.Fatalf("shared service list/get calls = %d/%d, want 3/0", len(listCalls), len(getCalls))
	}
	for i, filter := range listCalls {
		if filter.Limit != 5 || len(filter.Outcome) != 1 || filter.Outcome[0] != "denied" {
			t.Errorf("list call %d filter = %+v", i, filter)
		}
	}
	for i, actor := range actors {
		if actor != auditOperatorID {
			t.Errorf("list call %d principal actor = %q, want %q", i, actor, auditOperatorID)
		}
	}

	// 详情同样共用 Service.Get（页面与 API）。
	detailID := "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99"
	apiDetail := auditPageReq(h, http.MethodGet, "/api/v1/audit/"+detailID, "operator", nil)
	if apiDetail.Code != http.StatusOK {
		t.Fatalf("API audit detail = %d body=%s", apiDetail.Code, apiDetail.Body.String())
	}
	pageDetail := auditPageReq(h, http.MethodGet, "/audit-logs?event="+detailID, "operator", nil)
	if pageDetail.Code != http.StatusOK {
		t.Fatalf("page audit detail = %d body=%s", pageDetail.Code, pageDetail.Body.String())
	}
	_, getCalls, _ = rec.snapshot()
	if len(getCalls) != 2 || getCalls[0] != detailID || getCalls[1] != detailID {
		t.Fatalf("shared service get calls = %v, want [%s %s]", getCalls, detailID, detailID)
	}

	// 无权限（viewer 缺 audit:read）：页面/API 都由同一网关授权路径在 handler 前拒绝，
	// 不调用 service，并按路由 audit 元数据写拒绝审计。
	sink := &auditRecordingSink{}
	hDenied, err := server.NewHandler(uiConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithAuditService(rec),
		server.WithGateServices(httpx.GateServices{
			Authenticator: auditStubAuth(),
			Authorizer:    auditStubAuthorizer{},
			AuditSink:     sink,
		}),
	)
	if err != nil {
		t.Fatalf("NewHandler denied: %v", err)
	}
	deniedAPI := auditPageReq(hDenied, http.MethodGet, "/api/v1/audit", "viewer", nil)
	if deniedAPI.Code != http.StatusForbidden {
		t.Fatalf("viewer API audit = %d body=%s", deniedAPI.Code, deniedAPI.Body.String())
	}
	deniedPage := auditPageReq(hDenied, http.MethodGet, "/audit-logs", "viewer", nil)
	if deniedPage.Code != http.StatusForbidden {
		t.Fatalf("viewer page audit = %d body=%s", deniedPage.Code, deniedPage.Body.String())
	}
	// htmx 片段表示同样在网关授权层拒绝，且不泄露列表片段/HX-Redirect/HX-Trigger。
	deniedPartial := auditPageReq(hDenied, http.MethodGet, "/audit-logs", "viewer", map[string]string{
		"HX-Request": "true", "HX-Request-Type": "partial",
	})
	if deniedPartial.Code != http.StatusForbidden || strings.Contains(deniedPartial.Body.String(), "audit-logs-results") ||
		deniedPartial.Header().Get("HX-Redirect") != "" || deniedPartial.Header().Get("HX-Trigger") != "" {
		t.Fatalf("viewer partial audit = %d headers=%v body=%s", deniedPartial.Code, deniedPartial.Header(), deniedPartial.Body.String())
	}
	beforeDeniedCalls, _, _ := rec.snapshot()
	if calls, _, _ := rec.snapshot(); len(calls) != len(beforeDeniedCalls) {
		t.Fatalf("denied requests still reached service: list calls=%d, want %d", len(calls), len(beforeDeniedCalls))
	}
	events := sink.snapshot()
	routeSeen := map[string]int{}
	for _, ev := range events {
		if ev.Outcome == "denied" && ev.Principal.ActorID == auditViewerID {
			routeSeen[ev.RouteID]++
		}
	}
	if routeSeen["api.audit.list"] != 1 || routeSeen["page.audit_logs"] != 2 {
		t.Fatalf("shared authorization denial audit counts = %v events=%+v", routeSeen, events)
	}
}
