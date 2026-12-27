package audit

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/testutil/testkeys"
)

const (
	userID1 = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"
	userID2 = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13"
	teamID1 = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a14"
	envID1  = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a15"
	reqID1  = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a16"
	reqID2  = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a17"
)

func seedLogs(t *testing.T, st store.DB, w *Writer) {
	t.Helper()
	ctx := context.Background()
	entries := []Entry{
		{
			Action: string(ActionAPIKeyFailed), ActorType: ActorAnonymous,
			Details:   map[string]any{"reason": "invalid_api_key", "token_prefix": "cnx_12345678"},
			RequestID: reqID1, OccurredAt: core.Millis(1766000001000),
		},
		{
			Action: string(ActionSettingsUpdated), ActorType: ActorUser, ActorID: ptr(userID1),
			ResourceType: string(ResourceSettings), ResourceID: userID2,
			TeamID: ptr(teamID1), EnvID: ptr(envID1),
			Details:   map[string]any{"reason": "settings"},
			RequestID: reqID2, OccurredAt: core.Millis(1766000002000),
		},
		{
			Action: string(ActionAuthorizationDenied), Outcome: OutcomeDenied,
			ActorType: ActorAPIKey, ActorID: ptr(userID2),
			Details:    map[string]any{"reason": "forbidden"},
			OccurredAt: core.Millis(1766000003000),
		},
		{
			Action: string(ActionLoginSuccess), ActorType: ActorUser, ActorID: ptr(userID1),
			Outcome: OutcomeSuccess, Details: map[string]any{"reason": "login"},
			OccurredAt: core.Millis(1766000004000),
		},
	}
	for _, e := range entries {
		if _, err := w.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseQueryValidation(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantFields int
		wantCursor bool
	}{
		{"empty", "", 0, false},
		{"valid filters", "action=auth.api_key.failed,auth.login.success&outcome=failure&limit=10&sort=-occurred_at,id", 0, false},
		{"unknown parameter", "bogus=1", 1, false},
		{"bad action", "action=made.up", 1, false},
		{"duplicate action", "action=auth.login.success,auth.login.success", 1, false},
		{"bad limit", "limit=201", 1, false},
		{"bad sort", "sort=details", 1, false},
		{"descending id rejected", "sort=-id", 1, false},
		{"descending id in composite rejected", "sort=-occurred_at,-id", 1, false},
		{"bad timestamp", "occurred_from=2026-01-01", 1, false},
		{"inverted time range", "occurred_from=2026-01-01T00:00:00.000Z&occurred_to=2025-01-01T00:00:00.000Z", 1, false},
		{"bad uuid", "actor_id=not-uuid", 1, false},
		{"invalid cursor format", "cursor=not+valid!", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := url.ParseQuery(tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			_, fields, cursorErr := ParseQuery(v, false)
			if tc.wantCursor {
				if !errors.Is(cursorErr, core.ErrInvalidCursor) {
					t.Fatalf("expected ErrInvalidCursor, got %v", cursorErr)
				}
				return
			}
			if cursorErr != nil {
				t.Fatalf("unexpected cursor error: %v", cursorErr)
			}
			if len(fields) != tc.wantFields {
				t.Fatalf("fields = %+v, want %d", fields, tc.wantFields)
			}
		})
	}
	// 同步导出不接受 cursor/limit，接受 format。
	v, _ := url.ParseQuery("format=ndjson&action=auth.login.success")
	if _, fields, err := ParseQuery(v, true); err != nil || len(fields) != 0 {
		t.Fatalf("export query = %v / %v", fields, err)
	}
	if format, fields := ParseExportFormat(v); format != "ndjson" || len(fields) != 0 {
		t.Fatalf("export format = %q / %v", format, fields)
	}
	if _, fields := ParseExportFormat(url.Values{"format": {"xml"}}); len(fields) != 1 {
		t.Fatalf("bad format should fail: %+v", fields)
	}
}

func TestServiceListFilterCursorAndExportDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		w, _ := newTestWriter(t, st)
		seedLogs(t, st, w)
		signer := mustSigner(t, nil)
		svc := &Service{DB: st, CursorSigner: signer, Now: core.NowMillis}
		principal := httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: userID1}

		// 过滤：动作、结果、主体、资源、请求 ID、团队/环境、时间范围。
		filterCases := []struct {
			raw  string
			want int
		}{
			{"action=auth.api_key.failed", 1},
			{"action=auth.api_key.failed,auth.login.success", 2},
			{"outcome=denied", 1},
			{"actor_type=api_key", 1},
			{"actor_id=" + userID1, 2},
			{"resource_type=settings", 1},
			{"resource_id=" + userID2, 1},
			{"request_id=" + reqID2, 1},
			{"team_id=" + teamID1, 1},
			{"env_id=" + envID1, 1},
			{"occurred_from=2026-01-01T00:00:00.000Z", 0},
			{"occurred_from=2025-12-01T00:00:00.000Z&occurred_to=2026-01-01T00:00:00.000Z", 4},
		}
		for _, tc := range filterCases {
			v, _ := url.ParseQuery(tc.raw)
			f, fields, err := ParseQuery(v, false)
			if err != nil || len(fields) != 0 {
				t.Fatalf("parse %q: %v / %+v", tc.raw, err, fields)
			}
			data, appErr := svc.List(ctx, f, principal)
			if appErr != nil {
				t.Fatalf("list %q: %v", tc.raw, appErr)
			}
			if len(data.Items) != tc.want {
				t.Fatalf("filter %q returned %d items, want %d", tc.raw, len(data.Items), tc.want)
			}
		}

		// 游标分页：limit=2 逐页遍历，顺序稳定且无重复。
		v, _ := url.ParseQuery("limit=2&sort=-occurred_at")
		f, fields, err := ParseQuery(v, false)
		if err != nil || len(fields) != 0 {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		var ids []string
		pages := 0
		for {
			data, appErr := svc.List(ctx, f, principal)
			if appErr != nil {
				t.Fatal(appErr)
			}
			pages++
			if data.Pagination.Mode != core.PaginationModeCursor {
				t.Fatalf("pagination mode = %q", data.Pagination.Mode)
			}
			for _, item := range data.Items {
				if seen[item.ID] {
					t.Fatalf("duplicate item %s across cursor pages", item.ID)
				}
				seen[item.ID] = true
				ids = append(ids, item.ID)
			}
			if !data.Pagination.HasMore {
				if data.Pagination.NextCursor != nil {
					t.Fatal("next_cursor must be nil on last page")
				}
				break
			}
			if data.Pagination.NextCursor == nil {
				t.Fatal("has_more true with nil next_cursor")
			}
			f.Cursor = *data.Pagination.NextCursor
			if pages > 5 {
				t.Fatal("cursor pagination did not terminate")
			}
		}
		if pages != 2 || len(ids) != 4 || len(seen) != 4 {
			t.Fatalf("pages=%d ids=%d unique=%d", pages, len(ids), len(seen))
		}

		// 游标绑定：不同主体/过滤/limit/篡改/过期均 400 INVALID_CURSOR。
		first, fields, err := ParseQuery(url.Values{"limit": {"2"}}, false)
		if err != nil || len(fields) != 0 {
			t.Fatal(err)
		}
		p1, appErr := svc.List(ctx, first, principal)
		if appErr != nil || p1.Pagination.NextCursor == nil {
			t.Fatalf("first page = %+v / %v", p1, appErr)
		}
		cursor := *p1.Pagination.NextCursor
		otherPrincipal := httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: userID2}
		if _, appErr := svc.List(ctx, QueryFilter{Sort: first.Sort, Limit: 2, Cursor: cursor}, otherPrincipal); appErr == nil || appErr.Code != core.CodeInvalidCursor {
			t.Fatalf("cursor must bind principal: %v", appErr)
		}
		if _, appErr := svc.List(ctx, QueryFilter{Sort: first.Sort, Limit: 2, Cursor: cursor}, principal); appErr != nil {
			t.Fatalf("same binding should succeed: %v", appErr)
		}
		if _, appErr := svc.List(ctx, QueryFilter{Sort: first.Sort, Limit: 3, Cursor: cursor}, principal); appErr == nil || appErr.Code != core.CodeInvalidCursor {
			t.Fatalf("cursor must bind limit: %v", appErr)
		}
		tampered := []byte(cursor)
		if tampered[len(tampered)-3] == 'A' {
			tampered[len(tampered)-3] = 'B'
		} else {
			tampered[len(tampered)-3] = 'A'
		}
		if _, appErr := svc.List(ctx, QueryFilter{Sort: first.Sort, Limit: 2, Cursor: string(tampered)}, principal); appErr == nil || appErr.Code != core.CodeInvalidCursor {
			t.Fatalf("tampered cursor rejected: %v", appErr)
		}
		expiredPayload := core.CursorPayload{
			LastID: userID1, SortKey: "1766000002000",
			Binding: first.Sort, ExpiresAt: core.MillisFromTime(time.Now().Add(-time.Minute)),
		}
		expiredBinding := (&Service{}).bindingDigest(first, principal)
		expiredPayload.Binding = expiredBinding
		expiredToken, err := signer.Sign(ctx, expiredPayload)
		if err != nil {
			t.Fatal(err)
		}
		if _, appErr := svc.List(ctx, QueryFilter{Sort: first.Sort, Limit: 2, Cursor: expiredToken}, principal); appErr == nil || appErr.Code != core.CodeInvalidCursor {
			t.Fatalf("expired cursor rejected: %v", appErr)
		}

		// 详情与枚举。
		detail, appErr := svc.Get(ctx, p1.Items[0].ID)
		if appErr != nil || detail.ID != p1.Items[0].ID {
			t.Fatalf("get detail = %+v / %v", detail, appErr)
		}
		if _, appErr := svc.Get(ctx, "not-a-uuid"); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("invalid id must be 404: %v", appErr)
		}
		if _, appErr := svc.Get(ctx, userID1); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("missing id must be 404: %v", appErr)
		}
		if len(svc.Actions().Items) != len(AllActions()) || len(svc.ResourceTypes().Items) != len(ResourceTypes()) {
			t.Fatal("enum endpoints incomplete")
		}

		// 同步导出：csv/json/ndjson 均受相同过滤与脱敏约束。
		for _, format := range []string{"csv", "json", "ndjson"} {
			res, appErr := svc.Export(ctx, QueryFilter{Sort: "-occurred_at,id"}, format)
			if appErr != nil {
				t.Fatalf("export %s: %v", format, appErr)
			}
			if res.ContentType == "" || !strings.HasPrefix(res.Filename, "containix-audit-") || len(res.Body) == 0 {
				t.Fatalf("export %s metadata invalid: %+v", format, res)
			}
			if strings.Contains(string(res.Body), "cnx_12345678AAAA") {
				t.Fatalf("export %s leaked token", format)
			}
		}
	})
}

func TestCursorSignerWithKeyringSuite(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		suite crypto.CryptoSuite
	}{
		{"ephemeral", nil},
		{"keyring", testkeys.Suite(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := mustSigner(t, tc.suite)
			token, err := signer.Sign(ctx, core.CursorPayload{
				LastID: userID1, SortKey: "1766000000000", Binding: "test-binding",
				ExpiresAt: core.MillisFromTime(time.Now().Add(time.Minute)),
			})
			if err != nil {
				t.Fatal(err)
			}
			payload, err := signer.Verify(ctx, token)
			if err != nil || payload.LastID != userID1 || payload.Binding != "test-binding" {
				t.Fatalf("verify = %+v / %v", payload, err)
			}
			if _, err := signer.Verify(ctx, token+"A"); !errors.Is(err, core.ErrInvalidCursor) {
				t.Fatalf("tampered token = %v", err)
			}
		})
	}
}

func TestCompositeSortCursorDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		w, _ := newTestWriter(t, st)
		seedLogs(t, st, w)
		svc := &Service{DB: st, CursorSigner: mustSigner(t, nil)}
		principal := httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: userID1}

		// 复合排序：action,severity（含 id 升序 tiebreaker）逐页遍历必须覆盖全部 4 条且不重复。
		for _, sortExpr := range []string{"action,severity", "-occurred_at,action", "severity,-action"} {
			v, _ := url.ParseQuery("limit=2&sort=" + sortExpr)
			filter, fields, err := ParseQuery(v, false)
			if err != nil || len(fields) != 0 {
				t.Fatalf("parse %q: %v / %+v", sortExpr, err, fields)
			}
			var collected []string
			pages := 0
			for {
				data, appErr := svc.List(ctx, filter, principal)
				if appErr != nil {
					t.Fatalf("list %q: %v", sortExpr, appErr)
				}
				pages++
				for _, item := range data.Items {
					collected = append(collected, item.ID)
				}
				if !data.Pagination.HasMore {
					break
				}
				filter.Cursor = *data.Pagination.NextCursor
				if pages > 5 {
					t.Fatalf("cursor pagination for %q did not terminate", sortExpr)
				}
			}
			if pages != 2 || len(collected) != 4 {
				t.Fatalf("sort %q pages=%d items=%d (want 2/4)", sortExpr, pages, len(collected))
			}
			seen := map[string]bool{}
			for _, id := range collected {
				if seen[id] {
					t.Fatalf("sort %q duplicated %s", sortExpr, id)
				}
				seen[id] = true
			}
			// 与数据库全量排序顺序逐条比对。
			rows, err := st.Query(ctx, `SELECT id FROM audit_logs ORDER BY `+orderClause(filter.Sort))
			if err != nil {
				t.Fatal(err)
			}
			want := make([]string, 0, 4)
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				want = append(want, id)
			}
			_ = rows.Close()
			if strings.Join(collected, ",") != strings.Join(want, ",") {
				t.Fatalf("sort %q order = %v, want %v", sortExpr, collected, want)
			}
		}
	})
}

func TestExportStreamingByteCap(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		w, _ := newTestWriter(t, st)
		seedLogs(t, st, w)
		svc := &Service{DB: st, CursorSigner: mustSigner(t, nil), ExportMaxBytes: 64}
		for _, format := range []string{"csv", "json", "ndjson"} {
			_, appErr := svc.Export(ctx, QueryFilter{Sort: "-occurred_at,id"}, format)
			if appErr == nil || appErr.Code != core.CodePayloadTooLarge {
				t.Fatalf("export %s should fail fast on byte cap: %v", format, appErr)
			}
		}
	})
}
