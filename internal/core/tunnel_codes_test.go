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
