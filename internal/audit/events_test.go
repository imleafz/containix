package audit

import (
	"net"
	"sort"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/httpx"
)

func TestActionAndResourceCatalogs(t *testing.T) {
	seen := map[Action]bool{}
	for _, meta := range AllActions() {
		if seen[meta.Action] {
			t.Fatalf("duplicate action %q", meta.Action)
		}
		seen[meta.Action] = true
		if !ValidAction(string(meta.Action)) {
			t.Fatalf("catalog action not valid: %q", meta.Action)
		}
		if meta.ResourceType != ResourceNone && !ValidResourceType(string(meta.ResourceType)) {
			t.Fatalf("invalid default resource type for %q: %q", meta.Action, meta.ResourceType)
		}
		if !validSeverity(meta.Severity) || !validOutcome(meta.Outcome) {
			t.Fatalf("invalid default severity/outcome for %q", meta.Action)
		}
	}
	if len(seen) < 40 {
		t.Fatalf("too few actions: %d", len(seen))
	}
	for _, rt := range ResourceTypes() {
		if !ValidResourceType(rt) || rt == "" {
			t.Fatalf("invalid catalog resource type %q", rt)
		}
	}
	if !ValidResourceType("") {
		t.Fatal("empty resource type (no target) must be valid")
	}
	if ValidResourceType("nonexistent") || ValidAction("auth.nonexistent") {
		t.Fatal("unknown enum values must be rejected")
	}
	// 枚举端点按字典序升序且非空。
	all := AllActions()
	if !sort.SliceIsSorted(all, func(i, j int) bool { return all[i].Action < all[j].Action }) {
		t.Fatal("AllActions must be sorted by action")
	}
	infos := ActionInfos()
	if len(infos) != len(all) || infos[0].Action != string(all[0].Action) {
		t.Fatalf("ActionInfos mismatch: %d", len(infos))
	}
	rts := ResourceTypes()
	if !sort.StringsAreSorted(rts) {
		t.Fatal("ResourceTypes must be sorted lexicographically")
	}
	if meta, ok := Meta(ActionAPIKeyBatchRevoked); !ok || meta.ResourceType != ResourceAPIKey {
		t.Fatalf("API key batch revocation default resource = %q, want api_key", meta.ResourceType)
	}
	for _, token := range []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial, httpx.AuditTokenAuth} {
		if action, ok := EventForAuditToken(token); !ok || !ValidAction(string(action)) {
			t.Fatalf("token %q mapped to invalid action %q", token, action)
		}
	}
	if _, ok := EventForAuditToken(httpx.AuditTokenNone); ok {
		t.Fatal("none token must not map to an action")
	}
}

func TestMapGateEventAuthAndDenialMapping(t *testing.T) {
	info := httpx.ClientInfo{ClientIP: net.ParseIP("192.0.2.10")}
	cases := []struct {
		name        string
		ev          httpx.AuditEvent
		wantAction  Action
		wantActor   string
		wantActorID bool
		wantReason  string
	}{
		{
			name: "valid format api key failure",
			ev: httpx.AuditEvent{
				Outcome: "auth_failed", Reason: "invalid_api_key", CredentialKind: "api_key",
				TokenPrefix: "cnx_12345678",
				Principal:   httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key"},
				RequestID:   "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11", RouteID: "api.version.get",
			},
			wantAction: ActionAPIKeyFailed, wantActor: ActorAnonymous, wantReason: "invalid_api_key",
		},
		{
			name: "mixed credentials with valid api key",
			ev: httpx.AuditEvent{
				Outcome: "auth_failed", Reason: "mixed_credentials", CredentialKind: "api_key",
				TokenPrefix: "cnx_12345678",
				RequestID:   "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
			},
			wantAction: ActionAPIKeyFailed, wantActor: ActorAnonymous,
		},
		{
			name: "mixed credentials with machine token",
			ev: httpx.AuditEvent{
				Outcome: "auth_failed", Reason: "mixed_credentials", CredentialKind: "machine_token",
				RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
			},
			wantAction: ActionAuthenticationFail, wantActor: ActorAnonymous,
		},
		{
			name: "mixed credentials with internal token",
			ev: httpx.AuditEvent{
				Outcome: "auth_failed", Reason: "mixed_credentials", CredentialKind: "internal_token",
				RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
			},
			wantAction: ActionAuthenticationFail, wantActor: ActorAnonymous,
		},
		{
			name:       "invalid session",
			ev:         httpx.AuditEvent{Outcome: "auth_failed", Reason: "invalid_session", CredentialKind: "session", RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11"},
			wantAction: ActionAuthenticationFail, wantActor: ActorAnonymous,
		},
		{
			name:       "csrf failed",
			ev:         httpx.AuditEvent{Outcome: "csrf_failed", Reason: "origin_mismatch"},
			wantAction: ActionCSRFailed, wantActor: ActorAnonymous,
		},
		{
			name: "api key denial keeps actor id",
			ev: httpx.AuditEvent{
				Outcome: "denied", Reason: "forbidden",
				Principal: httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"},
			},
			wantAction: ActionAuthorizationDenied, wantActor: ActorAPIKey, wantActorID: true,
		},
		{
			name:       "object denial",
			ev:         httpx.AuditEvent{Outcome: "denied", Reason: "object_denied"},
			wantAction: ActionObjectDenied, wantActor: ActorAnonymous,
		},
		{
			name:       "elevation denied",
			ev:         httpx.AuditEvent{Outcome: "elevation_denied", Reason: "reason_missing_or_invalid"},
			wantAction: ActionElevationDenied, wantActor: ActorAnonymous,
		},
		{
			name: "elevation granted includes reason seconds and request id",
			ev: httpx.AuditEvent{
				Outcome:   "elevation_granted",
				RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
				Principal: httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"},
				Elevation: httpx.Elevation{Reason: "maintenance", Seconds: 120},
			},
			wantAction: ActionElevationGranted, wantActor: ActorUser, wantActorID: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := MapGateEvent(tc.ev, info)
			if entry.Action != string(tc.wantAction) {
				t.Fatalf("action = %q, want %q", entry.Action, tc.wantAction)
			}
			if entry.ActorType != tc.wantActor {
				t.Fatalf("actor type = %q, want %q", entry.ActorType, tc.wantActor)
			}
			if (entry.ActorID != nil) != tc.wantActorID {
				t.Fatalf("actor id presence = %v, want %v", entry.ActorID != nil, tc.wantActorID)
			}
			if entry.ResourceType == "" && entry.ResourceID != "" {
				t.Fatal("resource_id must be empty when resource_type is empty")
			}
			if entry.Details["client_ip"] != "192.0.2.10" {
				t.Fatalf("client_ip = %v", entry.Details["client_ip"])
			}
			if tc.ev.RequestID != "" {
				if entry.RequestID != tc.ev.RequestID || entry.Details["request_id"] != tc.ev.RequestID {
					t.Fatalf("request_id column/details = %q / %v, want %q", entry.RequestID, entry.Details["request_id"], tc.ev.RequestID)
				}
			}
			if tc.wantAction == ActionAPIKeyFailed && entry.Details["token_prefix"] != "cnx_12345678" {
				t.Fatalf("auth.api_key.failed missing token_prefix: %+v", entry.Details)
			}
			if tc.ev.CredentialKind != "" && entry.Details["credential_kind"] != tc.ev.CredentialKind {
				t.Fatalf("credential_kind = %v", entry.Details["credential_kind"])
			}
			if tc.wantReason != "" && entry.Details["reason"] != tc.wantReason {
				t.Fatalf("reason = %v, want %q", entry.Details["reason"], tc.wantReason)
			}
			if tc.ev.RouteID != "" && entry.Details["route_id"] != tc.ev.RouteID {
				t.Fatalf("route_id = %v", entry.Details["route_id"])
			}
			if tc.ev.Outcome == "elevation_granted" {
				if entry.Details["elevation_reason"] != "maintenance" || entry.Details["elevation_seconds"] != 120 {
					t.Fatalf("elevation details = %+v", entry.Details)
				}
			}
		})
	}
}

func TestRedactionSanitizesSecretsAndTokens(t *testing.T) {
	secretToken := "cnx_" + strings.Repeat("B", 43)
	hash := strings.Repeat("a", 64)
	details := map[string]any{
		"reason":        "invalid_api_key",
		"token_prefix":  "cnx_12345678",
		"token":         secretToken,
		"token_hash":    hash,
		"password":      "SuperSecret123",
		"Authorization": "Bearer " + secretToken,
		"Cookie":        "__Host-containix_session=" + secretToken,
		"nested": map[string]any{
			"secret_encrypted": "ciphertext",
			"note":             "bad\nline\r\n" + secretToken,
		},
		"list": []any{"ok", secretToken},
	}
	encoded, err := MarshalDetails(details)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{secretToken, "SuperSecret123", "ciphertext", hash, "\n", "\r"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("encoded details leaked %q: %s", forbidden, encoded)
		}
	}
	if !strings.Contains(encoded, Redacted) || !strings.Contains(encoded, "cnx_12345678") {
		t.Fatalf("expected redaction and token_prefix retention: %s", encoded)
	}
	if got := (RedactedValue(secretToken)).String(); got != Redacted {
		t.Fatalf("RedactedValue.String = %q", got)
	}

	// 安全基线 §1 全部 cnx* 令牌前缀与 MFA/节点/挑战/SCIM/入网凭据均须打码。
	prefixes := []string{"cnx_", "cnxs_", "cnxk_", "cnxn_", "cnxc_", "cnxt_", "cnxe_", "cnxo_"}
	for _, prefix := range prefixes {
		full := prefix + strings.Repeat("Z", 43)
		if got := SanitizeString("leaked=" + full + "&end"); strings.Contains(got, full) || !strings.Contains(got, Redacted) {
			t.Fatalf("prefix %q not redacted: %q", prefix, got)
		}
		encoded, err := MarshalDetails(map[string]any{"note": "value " + full})
		if err != nil || strings.Contains(encoded, full) {
			t.Fatalf("prefix %q leaked in details: %q / %v", prefix, encoded, err)
		}
	}
	// 12 字符展示前缀（cnx_ + 8）保持可读，不被误打码。
	prefix := "cnx_12345678"
	if got := SanitizeString(prefix); got != prefix {
		t.Fatalf("display token_prefix must be preserved: %q", got)
	}
}
