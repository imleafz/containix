package core

import (
	"net/http"
	"regexp"
	"testing"
)

func TestTunnelCodesExactAndUnique(t *testing.T) {
	// 协议 §7/§8.2/§11.1 新增与关键稳定码逐字核对。
	required := map[TunnelCode]string{
		TunnelTCPTargetDenied:            "TCP_TARGET_DENIED",
		TunnelTCPConnectFailed:           "TCP_CONNECT_FAILED",
		TunnelTCPConnectTimeout:          "TCP_CONNECT_TIMEOUT",
		TunnelTCPUnsupported:             "TCP_UNSUPPORTED",
		TunnelGoingAway:                  "GOING_AWAY",
		TunnelAgentPolicyDenied:          "AGENT_POLICY_DENIED",
		TunnelUpstreamUnavailable:        "UPSTREAM_UNAVAILABLE",
		TunnelUpstreamTimeout:            "UPSTREAM_TIMEOUT",
		TunnelTooManyStreams:             "TOO_MANY_STREAMS",
		TunnelSlowConsumer:               "SLOW_CONSUMER",
		TunnelProtocolVersionUnsupported: "PROTOCOL_VERSION_UNSUPPORTED",
		TunnelAgentVersionIncompatible:   "AGENT_VERSION_INCOMPATIBLE",
		TunnelFileInvalidPath:            "FILE_INVALID_PATH",
		TunnelFileIsSymlink:              "FILE_IS_SYMLINK",
	}
	for code, want := range required {
		if string(code) != want || code.String() != want {
			t.Errorf("tunnel code = %q, want %q", code, want)
		}
	}
	all := []TunnelCode{
		TunnelInvalidRequest, TunnelUnauthenticated, TunnelForbidden, TunnelNotFound,
		TunnelAgentOwnershipConflict, TunnelAgentUnavailable, TunnelInternalForwardUnavailable,
		TunnelServiceUnavailable, TunnelPayloadTooLarge, TunnelInternalError,
		TunnelNodeRevoked, TunnelEnvironmentDeleted, TunnelNodeMismatch, TunnelAgentPolicyDenied,
		TunnelBodyTooLarge, TunnelUpstreamUnavailable, TunnelUpstreamTimeout, TunnelHeadersTooLarge,
		TunnelProtocolVersionUnsupported, TunnelMalformedMessage, TunnelMessageTooLarge,
		TunnelInvalidStream, TunnelAgentVersionIncompatible, TunnelCapabilityUnsupported,
		TunnelServiceUnsupported, TunnelOwnershipLost, TunnelTooManyStreams, TunnelSlowConsumer,
		TunnelRegisterTimeout, TunnelHeartbeatTimeout, TunnelKeepaliveTimeout, TunnelDrainAckTimeout,
		TunnelCredentialRevoked, TunnelCredentialRotated, TunnelCredentialExpired,
		TunnelTCPTargetDenied, TunnelTCPConnectFailed, TunnelTCPConnectTimeout,
		TunnelTCPUnsupported, TunnelGoingAway,
		TunnelFileUnsupported, TunnelFileInvalidPath, TunnelFileNotFound, TunnelFilePermissionDenied,
		TunnelFileIsSymlink, TunnelFileNotFile, TunnelFileNotDir, TunnelFileTooLarge,
		TunnelFileTooManyEntries, TunnelFileExists, TunnelFileIOError,
	}
	pattern := regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$`)
	seen := make(map[TunnelCode]bool, len(all))
	for _, c := range all {
		if seen[c] {
			t.Errorf("duplicate tunnel code %q", c)
		}
		seen[c] = true
		if !pattern.MatchString(string(c)) {
			t.Errorf("tunnel code %q is not UPPER_SNAKE_CASE", c)
		}
	}
}

// 完整集合比对：所有已知隧道码必须恰好落在「已映射」与「显式无 HTTP 映射」两个集合之一。
func TestTunnelCodeSetCompleteness(t *testing.T) {
	expectedAll := []TunnelCode{
		TunnelInvalidRequest, TunnelUnauthenticated, TunnelForbidden, TunnelNotFound,
		TunnelAgentOwnershipConflict, TunnelAgentUnavailable, TunnelInternalForwardUnavailable,
		TunnelServiceUnavailable, TunnelPayloadTooLarge, TunnelInternalError,
		TunnelNodeRevoked, TunnelEnvironmentDeleted, TunnelNodeMismatch, TunnelAgentPolicyDenied,
		TunnelBodyTooLarge, TunnelUpstreamUnavailable, TunnelUpstreamTimeout, TunnelHeadersTooLarge,
		TunnelProtocolVersionUnsupported, TunnelMalformedMessage, TunnelMessageTooLarge,
		TunnelInvalidStream, TunnelAgentVersionIncompatible, TunnelCapabilityUnsupported,
		TunnelServiceUnsupported, TunnelOwnershipLost, TunnelTooManyStreams, TunnelSlowConsumer,
		TunnelRegisterTimeout, TunnelHeartbeatTimeout, TunnelKeepaliveTimeout, TunnelDrainAckTimeout,
		TunnelCredentialRevoked, TunnelCredentialRotated, TunnelCredentialExpired,
		TunnelTCPTargetDenied, TunnelTCPConnectFailed, TunnelTCPConnectTimeout,
		TunnelTCPUnsupported, TunnelGoingAway,
		TunnelFileUnsupported, TunnelFileInvalidPath, TunnelFileNotFound, TunnelFilePermissionDenied,
		TunnelFileIsSymlink, TunnelFileNotFile, TunnelFileNotDir, TunnelFileTooLarge,
		TunnelFileTooManyEntries, TunnelFileExists, TunnelFileIOError,
	}
	unmapped := map[TunnelCode]bool{
		TunnelNodeMismatch: true, TunnelHeadersTooLarge: true,
		TunnelProtocolVersionUnsupported: true, TunnelMalformedMessage: true,
		TunnelMessageTooLarge: true, TunnelInvalidStream: true,
		TunnelAgentVersionIncompatible: true, TunnelCapabilityUnsupported: true,
		TunnelServiceUnsupported: true, TunnelOwnershipLost: true,
		TunnelRegisterTimeout: true, TunnelHeartbeatTimeout: true,
		TunnelKeepaliveTimeout: true, TunnelDrainAckTimeout: true,
		TunnelCredentialRevoked: true, TunnelCredentialRotated: true,
		TunnelCredentialExpired: true, TunnelGoingAway: true,
		TunnelFileUnsupported: true, TunnelFilePermissionDenied: true,
		TunnelFileNotFile: true, TunnelFileNotDir: true,
		TunnelFileTooLarge: true, TunnelFileTooManyEntries: true,
		TunnelFileExists: true, TunnelFileIOError: true,
	}
	all := make(map[TunnelCode]bool, len(expectedAll))
	for _, c := range expectedAll {
		if all[c] {
			t.Fatalf("duplicate code in set %q", c)
		}
		all[c] = true
	}
	for c := range tunnelAPIMapping {
		if !all[c] {
			t.Errorf("mapping contains unknown tunnel code %q", c)
		}
		if unmapped[c] {
			t.Errorf("code %q appears in both mapped and unmapped sets", c)
		}
	}
	for c := range unmapped {
		if !all[c] {
			t.Errorf("unmapped set contains unknown tunnel code %q", c)
		}
		if _, ok := c.MappedAPICode(); ok {
			t.Errorf("code %q is both unmapped and mapped", c)
		}
	}
	if len(tunnelAPIMapping)+len(unmapped) != len(expectedAll) {
		t.Fatalf("partition incomplete: mapped=%d unmapped=%d total=%d", len(tunnelAPIMapping), len(unmapped), len(expectedAll))
	}
}

func TestTunnelToAPICodeMappingConsistency(t *testing.T) {
	// §11.1 对外映射逐项核对。
	want := map[TunnelCode]struct {
		code   Code
		status int
	}{
		TunnelInvalidRequest:             {CodeInvalidRequest, 400},
		TunnelUnauthenticated:            {CodeUnauthenticated, 401},
		TunnelForbidden:                  {CodeForbidden, 403},
		TunnelNodeRevoked:                {CodeForbidden, 403},
		TunnelEnvironmentDeleted:         {CodeForbidden, 403},
		TunnelAgentPolicyDenied:          {CodeForbidden, 403},
		TunnelTCPTargetDenied:            {CodeForbidden, 403},
		TunnelNotFound:                   {CodeNotFound, 404},
		TunnelFileNotFound:               {CodeNotFound, 404},
		TunnelFileIsSymlink:              {CodeNotFound, 404},
		TunnelFileInvalidPath:            {CodeValidationError, 422},
		TunnelPayloadTooLarge:            {CodePayloadTooLarge, 413},
		TunnelBodyTooLarge:               {CodePayloadTooLarge, 413},
		TunnelAgentOwnershipConflict:     {CodeAgentOwnershipConflict, 409},
		TunnelAgentUnavailable:           {CodeAgentUnavailable, 503},
		TunnelTooManyStreams:             {CodeAgentUnavailable, 503},
		TunnelSlowConsumer:               {CodeAgentUnavailable, 503},
		TunnelInternalForwardUnavailable: {CodeInternalForwardUnavailable, 503},
		TunnelServiceUnavailable:         {CodeServiceUnavailable, 503},
		TunnelUpstreamUnavailable:        {CodeServiceUnavailable, 503},
		TunnelUpstreamTimeout:            {CodeServiceUnavailable, 503},
		TunnelTCPConnectFailed:           {CodeServiceUnavailable, 503},
		TunnelTCPConnectTimeout:          {CodeServiceUnavailable, 503},
		TunnelTCPUnsupported:             {CodeServiceUnavailable, 503},
		TunnelInternalError:              {CodeInternalError, 500},
	}
	for tunnelCode, expected := range want {
		got, ok := tunnelCode.MappedAPICode()
		if !ok || got != expected.code || got.HTTPStatus() != expected.status {
			t.Errorf("%s.MappedAPICode() = %s, %v; want %s (%d)", tunnelCode, got, ok, expected.code, expected.status)
		}
	}
	if len(tunnelAPIMapping) != len(want) {
		t.Fatalf("mapping size = %d, want %d", len(tunnelAPIMapping), len(want))
	}
	for _, c := range tunnelAPIMapping {
		if !c.IsKnown() {
			t.Errorf("mapped API code %q is not a stable API error code", c)
		}
	}
	// GOING_AWAY 属关闭序列控制码，无 HTTP 外壳映射。
	if _, ok := TunnelGoingAway.MappedAPICode(); ok {
		t.Fatal("GOING_AWAY unexpectedly mapped to HTTP API code")
	}
	if http.StatusText(CodeServiceUnavailable.HTTPStatus()) == "" {
		t.Fatal("status text missing")
	}
}
