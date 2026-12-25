package protocol

import (
	"regexp"
	"strconv"
)

// semVerPattern 匹配 SemVer 2.0.0 发行版本：MAJOR.MINOR.PATCH，可选
// -prerelease 与 +build 元数据；不接受 v 前缀、缺段或前导零数字。
var semVerPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// CompatibleVersions 按协议 v1 兼容规则判断 Agent 与 Server 发行版本是否兼容：
//
//   - major == 0：要求 major.minor 相同（patch、预发布与构建标签不参与比较）；
//   - major >= 1：要求 major 相同且 |agent.minor - server.minor| <= 1（对称 N-1 窗口）；
//   - 空值或无法解析的版本按不兼容处理（fail-closed）。
//
// 该函数只判断协议 v1 的发行版本兼容窗口；protocol_version 仍由子协议与
// register.protocol_version 单独校验。
func CompatibleVersions(serverVersion, agentVersion string) bool {
	server, ok := parseMajorMinor(serverVersion)
	if !ok {
		return false
	}
	agent, ok := parseMajorMinor(agentVersion)
	if !ok {
		return false
	}
	if server.major != agent.major {
		return false
	}
	if server.major == 0 {
		return server.minor == agent.minor
	}
	diff := server.minor - agent.minor
	if diff < 0 {
		diff = -diff
	}
	return diff <= 1
}

type majorMinor struct {
	major int
	minor int
}

func parseMajorMinor(version string) (majorMinor, bool) {
	m := semVerPattern.FindStringSubmatch(version)
	if m == nil {
		return majorMinor{}, false
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return majorMinor{}, false
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return majorMinor{}, false
	}
	return majorMinor{major: major, minor: minor}, true
}
