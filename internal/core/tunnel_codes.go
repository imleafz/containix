package core

// TunnelCode 是 Agent 隧道控制面/流错误中的协议级错误码
// （[Agent 与隧道协议 v1] §2.9、§6、§7、§9、§11.1）。
//
// 这些码用于隧道 error.code、X-Containix-Tunnel-Error 与 TLV metadata，
// 不属于 /api/v1 的 HTTP ErrorEnvelope 错误码；对外 HTTP 映射必须使用 codes.go
// 中的 Code 常量（见协议 §11.1 的映射表）。
type TunnelCode string

const (
	// 与 API 码同名的隧道码（隧道层仍使用本类型以保持边界清晰）。
	TunnelInvalidRequest             TunnelCode = "INVALID_REQUEST"
	TunnelUnauthenticated            TunnelCode = "UNAUTHENTICATED"
	TunnelForbidden                  TunnelCode = "FORBIDDEN"
	TunnelNotFound                   TunnelCode = "NOT_FOUND"
	TunnelAgentOwnershipConflict     TunnelCode = "AGENT_OWNERSHIP_CONFLICT"
	TunnelAgentUnavailable           TunnelCode = "AGENT_UNAVAILABLE"
	TunnelInternalForwardUnavailable TunnelCode = "INTERNAL_FORWARD_UNAVAILABLE"
	TunnelServiceUnavailable         TunnelCode = "SERVICE_UNAVAILABLE"
	TunnelPayloadTooLarge            TunnelCode = "PAYLOAD_TOO_LARGE"
	TunnelInternalError              TunnelCode = "INTERNAL_ERROR"

	// 仅存在于隧道/控制面或流层的稳定码。
	TunnelNodeRevoked                TunnelCode = "NODE_REVOKED"
	TunnelEnvironmentDeleted         TunnelCode = "ENVIRONMENT_DELETED"
	TunnelNodeMismatch               TunnelCode = "NODE_MISMATCH"
	TunnelAgentPolicyDenied          TunnelCode = "AGENT_POLICY_DENIED"
	TunnelBodyTooLarge               TunnelCode = "BODY_TOO_LARGE"
	TunnelUpstreamUnavailable        TunnelCode = "UPSTREAM_UNAVAILABLE"
	TunnelUpstreamTimeout            TunnelCode = "UPSTREAM_TIMEOUT"
	TunnelHeadersTooLarge            TunnelCode = "HEADERS_TOO_LARGE"
	TunnelProtocolVersionUnsupported TunnelCode = "PROTOCOL_VERSION_UNSUPPORTED"
	TunnelMalformedMessage           TunnelCode = "MALFORMED_MESSAGE"
	TunnelMessageTooLarge            TunnelCode = "MESSAGE_TOO_LARGE"
	TunnelInvalidStream              TunnelCode = "INVALID_STREAM"
	TunnelAgentVersionIncompatible   TunnelCode = "AGENT_VERSION_INCOMPATIBLE"
	TunnelCapabilityUnsupported      TunnelCode = "CAPABILITY_UNSUPPORTED"
	TunnelServiceUnsupported         TunnelCode = "SERVICE_UNSUPPORTED"
	TunnelOwnershipLost              TunnelCode = "OWNERSHIP_LOST"
	TunnelTooManyStreams             TunnelCode = "TOO_MANY_STREAMS"
	TunnelSlowConsumer               TunnelCode = "SLOW_CONSUMER"
	TunnelRegisterTimeout            TunnelCode = "REGISTER_TIMEOUT"
	TunnelHeartbeatTimeout           TunnelCode = "HEARTBEAT_TIMEOUT"
	TunnelKeepaliveTimeout           TunnelCode = "KEEPALIVE_TIMEOUT"
	TunnelDrainAckTimeout            TunnelCode = "DRAIN_ACK_TIMEOUT"
	TunnelCredentialRevoked          TunnelCode = "CREDENTIAL_REVOKED"
	TunnelCredentialRotated          TunnelCode = "CREDENTIAL_ROTATED"
	TunnelCredentialExpired          TunnelCode = "CREDENTIAL_EXPIRED"
	TunnelTCPTargetDenied            TunnelCode = "TCP_TARGET_DENIED"
	TunnelTCPConnectFailed           TunnelCode = "TCP_CONNECT_FAILED"
	TunnelTCPConnectTimeout          TunnelCode = "TCP_CONNECT_TIMEOUT"
	TunnelTCPUnsupported             TunnelCode = "TCP_UNSUPPORTED"
	TunnelGoingAway                  TunnelCode = "GOING_AWAY"

	// 节点文件 TLV metadata 错误码（协议 §6）。
	TunnelFileUnsupported      TunnelCode = "FILE_UNSUPPORTED"
	TunnelFileInvalidPath      TunnelCode = "FILE_INVALID_PATH"
	TunnelFileNotFound         TunnelCode = "FILE_NOT_FOUND"
	TunnelFilePermissionDenied TunnelCode = "FILE_PERMISSION_DENIED"
	TunnelFileIsSymlink        TunnelCode = "FILE_IS_SYMLINK"
	TunnelFileNotFile          TunnelCode = "FILE_NOT_FILE"
	TunnelFileNotDir           TunnelCode = "FILE_NOT_DIR"
	TunnelFileTooLarge         TunnelCode = "FILE_TOO_LARGE"
	TunnelFileTooManyEntries   TunnelCode = "FILE_TOO_MANY_ENTRIES"
	TunnelFileExists           TunnelCode = "FILE_EXISTS"
	TunnelFileIOError          TunnelCode = "FILE_IO_ERROR"
)

func (c TunnelCode) String() string { return string(c) }

// tunnelAPIMapping 固定协议 §11.1（及 §7/§8.2）中已无歧义的隧道→HTTP API 错误码映射。
// 上下文相关映射（如 FILE_TOO_LARGE 预览与写上传、CAPABILITY_UNSUPPORTED 的 Helm tcp
// 能力缺失）由领域服务按端点语义选择，不在此表中强行归一。
var tunnelAPIMapping = map[TunnelCode]Code{
	TunnelInvalidRequest:             CodeInvalidRequest,
	TunnelUnauthenticated:            CodeUnauthenticated,
	TunnelForbidden:                  CodeForbidden,
	TunnelNodeRevoked:                CodeForbidden,
	TunnelEnvironmentDeleted:         CodeForbidden,
	TunnelAgentPolicyDenied:          CodeForbidden,
	TunnelTCPTargetDenied:            CodeForbidden,
	TunnelNotFound:                   CodeNotFound,
	TunnelFileNotFound:               CodeNotFound,
	TunnelFileIsSymlink:              CodeNotFound,
	TunnelFileInvalidPath:            CodeValidationError,
	TunnelPayloadTooLarge:            CodePayloadTooLarge,
	TunnelBodyTooLarge:               CodePayloadTooLarge,
	TunnelAgentOwnershipConflict:     CodeAgentOwnershipConflict,
	TunnelAgentUnavailable:           CodeAgentUnavailable,
	TunnelTooManyStreams:             CodeAgentUnavailable,
	TunnelSlowConsumer:               CodeAgentUnavailable,
	TunnelInternalForwardUnavailable: CodeInternalForwardUnavailable,
	TunnelServiceUnavailable:         CodeServiceUnavailable,
	TunnelUpstreamUnavailable:        CodeServiceUnavailable,
	TunnelUpstreamTimeout:            CodeServiceUnavailable,
	TunnelTCPConnectFailed:           CodeServiceUnavailable,
	TunnelTCPConnectTimeout:          CodeServiceUnavailable,
	TunnelTCPUnsupported:             CodeServiceUnavailable,
	TunnelInternalError:              CodeInternalError,
}

// MappedAPICode 返回协议 §11.1 已明确的对外 HTTP API 错误码；
// 没有无歧义对外映射的隧道控制码（如 GOING_AWAY、协议关闭码）返回 false。
func (c TunnelCode) MappedAPICode() (Code, bool) {
	code, ok := tunnelAPIMapping[c]
	return code, ok
}
