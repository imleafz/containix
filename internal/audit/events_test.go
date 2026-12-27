package audit

import (
	"net"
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
	// 枚举端点顺序稳定且非空。
	infos := ActionInfos()
	if len(infos) != len(AllActions()) || infos[0].Action != string(AllActions()[0].Action) {
		t.Fatalf("ActionInfos mismatch: %d", len(infos))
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
				Outcome: "auth_failed", Reason: "invalid_api_key",
				Principal: httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key"},
				RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11", RouteID: "api.version.get",
			},
			wantAction: ActionAPIKeyFailed, wantActor: ActorAnonymous,
		},
		{
			name: "mixed credentials with valid api key",
			ev: httpx.AuditEvent{
				Outcome: "auth_failed", Reason: "mixed_credentials",
				Principal: httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key"},
			},
			wantAction: ActionAPIKeyFailed, wantActor: ActorAnonymous,
		},
		{
			name:       "invalid session",
			ev:         httpx.AuditEvent{Outcome: "auth_failed", Reason: "invalid_session"},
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
			name: "elevation granted includes reason and seconds",
			ev: httpx.AuditEvent{
				Outcome:   "elevation_granted",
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
			if tc.ev.RequestID != "" && entry.RequestID != tc.ev.RequestID {
				t.Fatalf("request_id = %q", entry.RequestID)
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
}
