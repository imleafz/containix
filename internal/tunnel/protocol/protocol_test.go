package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func TestProtocolConstants(t *testing.T) {
	if ProtocolVersion != 1 {
		t.Fatalf("ProtocolVersion=%d", ProtocolVersion)
	}
	if TunnelSubprotocol != "containix.tunnel.v1" || ExecBinarySubprotocol != "containix.exec.binary.v1" || InternalSubprotocol != "containix.internal.v1" {
		t.Fatal("子协议名与规范不一致")
	}
	caps := CapabilitiesV1()
	if !slices.Equal(caps, []string{"docker", "files", "kubernetes", "tcp"}) {
		t.Fatalf("CapabilitiesV1=%v", caps)
	}
	for _, cap := range caps {
		if !IsKnownCapability(cap) {
			t.Fatalf("IsKnownCapability(%q)=false", cap)
		}
	}
	if IsKnownCapability("") || IsKnownCapability("exec") {
		t.Fatal("未知能力名不应判为已知")
	}
	if MaxWebSocketMessageBytes != (1<<20)+12 {
		t.Fatalf("MaxWebSocketMessageBytes=%d", MaxWebSocketMessageBytes)
	}
	if MaxStreamsPerTunnel != 64 || YamuxAcceptBacklog != 256 || YamuxMaxStreamWindowSize != 1<<20 {
		t.Fatal("yamux 协议常量与规范不一致")
	}
	if YamuxStreamCloseTimeout != 0 {
		t.Fatalf("YamuxStreamCloseTimeout=%v", YamuxStreamCloseTimeout)
	}
	if MaxInternalDataBytes != 65548 {
		t.Fatalf("MaxInternalDataBytes=%d, want 65548", MaxInternalDataBytes)
	}
	if MaxInternalDataBytes != StreamPrefaceHeaderBytes+MaxStreamMetaBytes {
		t.Fatalf("MaxInternalDataBytes=%d 未覆盖最大流前导", MaxInternalDataBytes)
	}
	if MaxInternalMessageBytes != 65549 {
		t.Fatalf("MaxInternalMessageBytes=%d, want 65549", MaxInternalMessageBytes)
	}
	if MaxInternalMessageBytes != MaxInternalDataBytes+1 {
		t.Fatalf("MaxInternalMessageBytes=%d 与 DATA 上限不一致", MaxInternalMessageBytes)
	}
	if NodeCredentialPrefix != "cnxn_" || NodeCredentialLength != 48 || NodeCredentialBase64Chars != 43 || NodeCredentialPayloadBytes != 32 {
		t.Fatalf("节点凭据常量不符: prefix=%q len=%d chars=%d payload=%d", NodeCredentialPrefix, NodeCredentialLength, NodeCredentialBase64Chars, NodeCredentialPayloadBytes)
	}
	if ControlLengthPrefixBytes != 4 || MaxControlMessageBytes != 64*1024 {
		t.Fatalf("控制面常量不符: header=%d max=%d", ControlLengthPrefixBytes, MaxControlMessageBytes)
	}
	if YamuxHeaderBytes != 12 || YamuxInitialStreamWindow != 256*1024 || StreamPrefaceHeaderBytes != 12 || MaxStreamMetaBytes != 64*1024 {
		t.Fatalf("流常量不符: yamuxHeader=%d initialWindow=%d prefaceHeader=%d maxMeta=%d", YamuxHeaderBytes, YamuxInitialStreamWindow, StreamPrefaceHeaderBytes, MaxStreamMetaBytes)
	}
	if FileFrameHeaderBytes != 5 || MaxFileMetaBytes != 64*1024 || MaxFileDataBytes != 256*1024 || MaxFileFramePayload != 256*1024 {
		t.Fatalf("文件帧常量不符: header=%d meta=%d data=%d maxPayload=%d", FileFrameHeaderBytes, MaxFileMetaBytes, MaxFileDataBytes, MaxFileFramePayload)
	}
	if MaxExecMessageBytes != 64*1024 || MaxExecControlBytes != 4*1024 || ExecDataPayloadMax != 64*1024-1 || ExecStreamStdin != 0 || ExecStreamStdout != 1 || ExecStreamStderr != 2 {
		t.Fatalf("终端帧常量不符: msg=%d ctrl=%d payloadMax=%d", MaxExecMessageBytes, MaxExecControlBytes, ExecDataPayloadMax)
	}
}

func TestExportedTimeoutConstants(t *testing.T) {
	cases := []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{"YamuxKeepAliveInterval", YamuxKeepAliveInterval, 15 * time.Second},
		{"YamuxConnectionWriteTimeout", YamuxConnectionWriteTimeout, 10 * time.Second},
		{"YamuxStreamOpenTimeout", YamuxStreamOpenTimeout, 15 * time.Second},
		{"YamuxStreamCloseTimeout", YamuxStreamCloseTimeout, 0},
		{"HeartbeatInterval", HeartbeatInterval, 5 * time.Second},
		{"HeartbeatTimeout", HeartbeatTimeout, 15 * time.Second},
		{"OwnershipLeaseTTL", OwnershipLeaseTTL, 30 * time.Second},
		{"OwnershipRenewPeriod", OwnershipRenewPeriod, 10 * time.Second},
		{"WebSocketPingInterval", WebSocketPingInterval, 15 * time.Second},
		{"WebSocketPongTimeout", WebSocketPongTimeout, 10 * time.Second},
		{"RegisterSendTimeout", RegisterSendTimeout, 5 * time.Second},
		{"RegisterTimeout", RegisterTimeout, 10 * time.Second},
		{"ReconnectBase", ReconnectBase, time.Second},
		{"ReconnectCap", ReconnectCap, 60 * time.Second},
		{"TCPRelaySetupTimeout", TCPRelaySetupTimeout, 5 * time.Second},
		{"TCPRelayIdleTimeout", TCPRelayIdleTimeout, 10 * time.Minute},
		{"TCPRelayWriteTimeout", TCPRelayWriteTimeout, 30 * time.Second},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Fatalf("%s=%v, want %v", tc.name, tc.got, tc.want)
		}
	}
	if !YamuxEnableKeepAlive {
		t.Fatal("YamuxEnableKeepAlive 必须为 true")
	}
}

func TestCompatibleVersions(t *testing.T) {
	cases := []struct {
		server string
		agent  string
		want   bool
	}{
		// 1.x 对称 N-1 窗口：|agent.minor - server.minor| <= 1。
		{"1.5.0", "1.4.0", true},
		{"1.4.0", "1.5.0", true},
		{"1.5.0", "1.5.0", true},
		{"1.5.9", "1.5.0", true},
		{"1.5.0", "1.3.9", false},
		{"1.3.9", "1.5.0", false},
		{"1.5.0", "2.5.0", false},
		{"1.5.0", "0.5.0", false},
		{"1.5.0-alpha.1", "1.4.2+build.7", true},
		// 0.x 无跨 minor 兼容承诺：要求 major.minor 相同。
		{"0.1.0", "0.1.9", true},
		{"0.1.9", "0.1.0-dev", true},
		{"0.1.0", "0.2.0", false},
		{"0.1.0", "0.0.9", false},
		{"0.0.1", "0.0.1", true},
		// 不可解析/空值 fail-closed。
		{"", "0.1.0", false},
		{"0.1.0", "", false},
		{"1.4", "1.4.0", false},
		{"1.4.0", "v1.4.0", false},
		{"1.4.0.1", "1.4.0", false},
		{"01.4.0", "1.4.0", false},
		{"1.4.0-", "1.4.0", false},
	}
	for _, tc := range cases {
		if got := CompatibleVersions(tc.server, tc.agent); got != tc.want {
			t.Fatalf("CompatibleVersions(%q, %q)=%v, want %v", tc.server, tc.agent, got, tc.want)
		}
	}
}

func TestNodeCredentialFormat(t *testing.T) {
	payload := make([]byte, NodeCredentialPayloadBytes)
	for i := range payload {
		payload[i] = byte(i)
	}
	valid := NodeCredentialPrefix + base64.RawURLEncoding.EncodeToString(payload)
	if len(valid) != 48 {
		t.Fatalf("凭据示例长度=%d, want 48", len(valid))
	}
	if len(valid) != NodeCredentialLength {
		t.Fatalf("NodeCredentialLength=%d, want %d", NodeCredentialLength, len(valid))
	}
	if !ValidNodeCredentialFormat(valid) {
		t.Fatal("合法 48 字符节点凭据应通过格式校验")
	}
	invalid := []string{
		"",
		"cnxn_" + strings.Repeat("A", 42),       // 47 字符
		"cnxn_" + strings.Repeat("A", 44),       // 49 字符
		"cnxm_" + strings.Repeat("A", 43),       // 前缀错误
		"cnxn_" + strings.Repeat("A", 42) + "=", // 填充
		"cnxn_" + strings.Repeat("A", 42) + "+", // 非 URL 字符
		"cnxn_" + strings.Repeat("A", 42) + "_a",
		"cnx_" + strings.Repeat("A", 44),
	}
	for _, tok := range invalid {
		if ValidNodeCredentialFormat(tok) {
			t.Fatalf("非法凭据应拒绝: len=%d %q", len(tok), tok)
		}
	}
}

func TestCloseReason(t *testing.T) {
	cases := map[int]string{
		CloseNormalClosure:     "normal",
		CloseGoingAway:         "going_away",
		CloseProtocolError:     "protocol_error",
		CloseUnsupportedData:   "unsupported_data",
		ClosePolicyViolation:   "policy_violation",
		CloseMessageTooBig:     "message_too_big",
		CloseInternalServerErr: "internal_error",
		CloseUnauthenticated:   "unauthenticated",
		CloseForbidden:         "forbidden",
		CloseExpiredOrIdle:     "timeout",
		CloseOwnershipLost:     "ownership_lost",
		9999:                   "unknown",
	}
	for code, want := range cases {
		if got := CloseReason(code); got != want {
			t.Fatalf("CloseReason(%d)=%q, want %q", code, got, want)
		}
	}
	if CloseUnauthenticated < 4000 || CloseOwnershipLost > 4999 {
		t.Fatal("私有闭合码必须在 4000-4999")
	}
}

func TestControlFrameGolden(t *testing.T) {
	env, err := NewEnvelope(MessageHeartbeat, HeartbeatPayload{Seq: 1, SentAt: "2026-12-25T09:00:00.000Z"})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteControlFrame(&buf, env); err != nil {
		t.Fatal(err)
	}
	wantJSON := `{"version":1,"type":"heartbeat","payload":{"seq":1,"sent_at":"2026-12-25T09:00:00.000Z"}}`
	raw := buf.Bytes()
	if len(raw) < ControlLengthPrefixBytes {
		t.Fatal("帧过短")
	}
	if got := binary.BigEndian.Uint32(raw[:4]); int(got) != len(wantJSON) {
		t.Fatalf("长度前缀=%d, want %d", got, len(wantJSON))
	}
	if string(raw[4:]) != wantJSON {
		t.Fatalf("JSON=%s, want %s", raw[4:], wantJSON)
	}

	got, err := ReadControlFrame(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.Type != MessageHeartbeat {
		t.Fatalf("信封=%+v", got)
	}
	var hb HeartbeatPayload
	if err := DecodePayload(got, &hb); err != nil {
		t.Fatal(err)
	}
	if hb.Seq != 1 || hb.SentAt != "2026-12-25T09:00:00.000Z" {
		t.Fatalf("payload=%+v", hb)
	}
}

func TestControlPayloadFieldNames(t *testing.T) {
	// 锁定线级字段名，防止下游实现漂移。
	registered, err := NewEnvelope(MessageRegistered, RegisteredPayload{
		SessionID: "s1", NodeID: "n1", EnvironmentID: "e1", ProtocolVersion: 1,
		ServerTime: "2026-12-25T09:00:00.000Z", HeartbeatIntervalMS: 5000, HeartbeatTimeoutMS: 15000,
		AcceptedCapabilities: []string{"docker"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalEnvelope(registered)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		`"session_id"`, `"node_id"`, `"environment_id"`, `"protocol_version"`,
		`"server_time"`, `"heartbeat_interval_ms"`, `"heartbeat_timeout_ms"`, `"accepted_capabilities"`,
	} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("注册确认缺少字段 %s: %s", key, raw)
		}
	}
	// 零值可选字段按契约省略。
	reg, err := NewEnvelope(MessageRegister, RegisterPayload{
		NodeID: "n1", AgentVersion: "0.1.0", ProtocolVersion: 1, Capabilities: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	regRaw, err := MarshalEnvelope(reg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(regRaw), `"os"`) || strings.Contains(string(regRaw), `"arch"`) {
		t.Fatalf("可选字段为空时应省略: %s", regRaw)
	}
}

func TestControlFrameErrors(t *testing.T) {
	makeFrame := func(n uint32, body string) []byte {
		var b bytes.Buffer
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], n)
		b.Write(hdr[:])
		b.WriteString(body)
		return b.Bytes()
	}
	if _, err := ReadControlFrame(bytes.NewReader(makeFrame(0, ""))); !errors.Is(err, ErrControlMessageEmpty) {
		t.Fatalf("0 长度应拒绝: %v", err)
	}
	if _, err := ReadControlFrame(bytes.NewReader(makeFrame(MaxControlMessageBytes+1, ""))); !errors.Is(err, ErrControlMessageTooLarge) {
		t.Fatalf("超限应拒绝: %v", err)
	}
	for _, body := range []string{
		`{"version":2,"type":"heartbeat","payload":{}}`,
		`{"version":1,"type":"unknown","payload":{}}`,
		`{"version":1,"type":"heartbeat","payload":[]}`,
		`{"version":1,"type":"heartbeat","payload":{`,
	} {
		if _, err := UnmarshalEnvelope([]byte(body)); err == nil {
			t.Fatalf("应拒绝 %s", body)
		}
	}
	// 未知顶层字段按前向兼容忽略。
	env, err := UnmarshalEnvelope([]byte(`{"version":1,"type":"heartbeat","payload":{"seq":2},"extra":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if env.Type != MessageHeartbeat {
		t.Fatalf("type=%s", env.Type)
	}
	// payload 未知字段由 DecodePayload 拒绝。
	unknownEnv, err := UnmarshalEnvelope([]byte(`{"version":1,"type":"heartbeat","payload":{"seq":2,"extra":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := DecodePayload(unknownEnv, &HeartbeatPayload{}); err == nil {
		t.Fatal("payload 未知字段应拒绝")
	}
	if _, err := NewEnvelope("nope", HeartbeatPayload{}); !errors.Is(err, ErrUnknownMessageType) {
		t.Fatalf("未知类型: %v", err)
	}
	if _, err := NewEnvelope(MessageError, []string{"x"}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("非对象 payload 应拒绝: %v", err)
	}
	if _, err := MarshalEnvelope(Envelope{Version: 2, Type: MessageError, Payload: json.RawMessage(`{}`)}); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("版本错误: %v", err)
	}
	big := json.RawMessage(`{"code":"x","message":"` + strings.Repeat("a", MaxControlMessageBytes) + `"}`)
	if _, err := MarshalEnvelope(Envelope{Version: 1, Type: MessageError, Payload: big}); !errors.Is(err, ErrControlMessageTooLarge) {
		t.Fatalf("超大信封: %v", err)
	}
}

type countingWriter struct {
	bytes.Buffer
	writes int
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(p)
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p) - 1, nil
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *lockedBuffer) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.buf.Bytes()...)
}

func TestControlFrameSingleWrite(t *testing.T) {
	env, err := NewEnvelope(MessageHeartbeat, HeartbeatPayload{Seq: 7, SentAt: "2026-12-25T09:00:00.000Z"})
	if err != nil {
		t.Fatal(err)
	}
	var cw countingWriter
	if err := WriteControlFrame(&cw, env); err != nil {
		t.Fatal(err)
	}
	if cw.writes != 1 {
		t.Fatalf("WriteControlFrame 应单次 Write 写出完整帧, writes=%d", cw.writes)
	}
	if got, err := ReadControlFrame(bytes.NewReader(cw.Bytes())); err != nil || got.Type != MessageHeartbeat {
		t.Fatalf("单次写帧应可读: got=%+v err=%v", got, err)
	}
	if err := WriteControlFrame(shortWriter{}, env); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("短写应返回 io.ErrShortWrite: %v", err)
	}
}

func TestControlFrameConcurrentAndSplitRead(t *testing.T) {
	var w lockedBuffer
	const goroutines, perGoroutine = 16, 8
	var wg sync.WaitGroup
	errs := make(chan error, goroutines*perGoroutine)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				seq := uint64(g*perGoroutine + i + 1)
				env, err := NewEnvelope(MessageHeartbeat, HeartbeatPayload{Seq: seq, SentAt: "2026-12-25T09:00:00.000Z"})
				if err != nil {
					errs <- err
					return
				}
				if err := WriteControlFrame(&w, env); err != nil {
					errs <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	// 单次 Write 保证每帧字节连续；用逐字节 Reader 验证分帧读取不依赖单次 Read。
	raw := w.Bytes()
	seen := make(map[uint64]bool, goroutines*perGoroutine)
	r := iotest.OneByteReader(bytes.NewReader(raw))
	for {
		env, err := ReadControlFrame(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("分帧读取失败: %v", err)
		}
		var hb HeartbeatPayload
		if err := DecodePayload(env, &hb); err != nil {
			t.Fatalf("解析并发帧 payload: %v", err)
		}
		if seen[hb.Seq] {
			t.Fatalf("重复 seq=%d", hb.Seq)
		}
		seen[hb.Seq] = true
	}
	if len(seen) != goroutines*perGoroutine {
		t.Fatalf("帧数=%d, want %d", len(seen), goroutines*perGoroutine)
	}
}

func TestStreamPrefaceGolden(t *testing.T) {
	meta := []byte(`{"request_id":"req-1","op":"read"}`)
	encoded, err := EncodeStreamPreface(StreamKindFiles, 0, meta)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) != StreamPrefaceHeaderBytes+len(meta) {
		t.Fatalf("长度=%d", len(encoded))
	}
	if string(encoded[:4]) != "CNXS" || encoded[4] != 1 || encoded[5] != StreamKindFiles {
		t.Fatalf("头部=%x", encoded[:12])
	}
	if binary.BigEndian.Uint16(encoded[6:8]) != 0 || binary.BigEndian.Uint32(encoded[8:12]) != uint32(len(meta)) {
		t.Fatalf("flags/meta_len=%x", encoded[:12])
	}
	if !bytes.Equal(encoded[12:], meta) {
		t.Fatal("meta 不匹配")
	}

	got, err := ReadStreamPreface(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != StreamKindFiles || got.Flags != 0 || !bytes.Equal(got.Meta, meta) {
		t.Fatalf("preface=%+v", got)
	}

	emptyMeta, err := EncodeStreamPreface(StreamKindTCP, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ReadStreamPreface(bytes.NewReader(emptyMeta))
	if err != nil || string(got.Meta) != "{}" {
		t.Fatalf("空 meta 应规范化为 {}: %+v err=%v", got, err)
	}
}

func TestStreamPrefaceErrors(t *testing.T) {
	valid, err := EncodeStreamPreface(StreamKindDocker, 0, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		mod  func([]byte) []byte
	}{
		{"magic", func(b []byte) []byte { b[0] = 'X'; return b }},
		{"version", func(b []byte) []byte { b[4] = 2; return b }},
		{"kind", func(b []byte) []byte { b[5] = 0x7f; return b }},
		{"flags", func(b []byte) []byte { b[7] = 1; return b }},
		{"zero-meta-len", func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[8:12], 0)
			return b[:12]
		}},
		{"invalid-json", func(b []byte) []byte { return append(b[:12:12], []byte("[1]")...) }},
		{"too-large-meta", func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[8:12], MaxStreamMetaBytes+1)
			return b[:12]
		}},
	}
	for _, tc := range cases {
		raw := append([]byte(nil), valid...)
		raw = tc.mod(raw)
		if _, err := ReadStreamPreface(bytes.NewReader(raw)); err == nil {
			t.Fatalf("%s 应失败", tc.name)
		}
	}
	if _, err := EncodeStreamPreface(0xff, 0, []byte(`{}`)); !errors.Is(err, ErrInvalidStreamPreface) {
		t.Fatalf("未知 kind: %v", err)
	}
	if _, err := EncodeStreamPreface(StreamKindDocker, 1, []byte(`{}`)); !errors.Is(err, ErrInvalidStreamPreface) {
		t.Fatalf("编码端应拒绝非零 flags: %v", err)
	}
	bigMeta := append([]byte(`{"a":"`), bytes.Repeat([]byte("a"), MaxStreamMetaBytes)...)
	bigMeta = append(bigMeta, []byte(`"}`)...)
	if _, err := EncodeStreamPreface(StreamKindDocker, 0, bigMeta); !errors.Is(err, ErrStreamMetaTooLarge) {
		t.Fatalf("meta 超限: %v", err)
	}
}

func TestStreamPrefaceMaxMetaBoundary(t *testing.T) {
	// 构造恰好 65536 字节（MaxStreamMetaBytes）的 JSON 对象：{"pad":"aa...a"}。
	const prefix, suffix = `{"pad":"`, `"}`
	meta := make([]byte, 0, MaxStreamMetaBytes)
	meta = append(meta, prefix...)
	meta = append(meta, bytes.Repeat([]byte("a"), MaxStreamMetaBytes-len(prefix)-len(suffix))...)
	meta = append(meta, suffix...)
	if len(meta) != MaxStreamMetaBytes {
		t.Fatalf("meta 长度=%d, want %d", len(meta), MaxStreamMetaBytes)
	}
	preface, err := EncodeStreamPreface(StreamKindDocker, 0, meta)
	if err != nil {
		t.Fatalf("最大 meta 应可编码: %v", err)
	}
	if len(preface) != 65548 {
		t.Fatalf("最大流前导长度=%d, want 65548", len(preface))
	}
	if len(preface) != StreamPrefaceHeaderBytes+MaxStreamMetaBytes {
		t.Fatalf("最大流前导长度=%d 与常量不一致", len(preface))
	}
	if len(preface) != MaxInternalDataBytes {
		t.Fatalf("最大流前导长度=%d 与内部 DATA 上限不一致", len(preface))
	}
	got, err := ReadStreamPreface(bytes.NewReader(preface))
	if err != nil || got.Kind != StreamKindDocker || len(got.Meta) != MaxStreamMetaBytes {
		t.Fatalf("最大 meta 读取失败: kind=%d meta=%d err=%v", got.Kind, len(got.Meta), err)
	}
	// 首条内部 DATA 必须能一次携带完整最大流前导（65548 字节），WS 消息为 65549。
	internal, err := EncodeInternalFrame(InternalFrameData, preface)
	if err != nil {
		t.Fatalf("最大流前导应装入单条内部 DATA: %v", err)
	}
	if len(internal) != MaxInternalMessageBytes {
		t.Fatalf("内部消息长度=%d, want %d", len(internal), MaxInternalMessageBytes)
	}
	kind, data, err := DecodeInternalFrame(internal)
	if err != nil || kind != InternalFrameData || !bytes.Equal(data, preface) {
		t.Fatalf("内部 DATA 解码失败: kind=%d len=%d err=%v", kind, len(data), err)
	}
	// meta 超过 65536 必须拒绝。
	tooBig := make([]byte, 0, MaxStreamMetaBytes+1)
	tooBig = append(tooBig, prefix...)
	tooBig = append(tooBig, bytes.Repeat([]byte("a"), MaxStreamMetaBytes+1-len(prefix)-len(suffix))...)
	tooBig = append(tooBig, suffix...)
	if _, err := EncodeStreamPreface(StreamKindDocker, 0, tooBig); !errors.Is(err, ErrStreamMetaTooLarge) {
		t.Fatalf("meta 65537 应拒绝: %v", err)
	}
}

func TestTCPHandshake(t *testing.T) {
	okBytes, err := EncodeTCPHandshake(TCPHandshakeOK, []byte(`{"request_id":"r1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if okBytes[0] != TCPHandshakeOK || binary.BigEndian.Uint32(okBytes[1:5]) != uint32(len(`{"request_id":"r1"}`)) {
		t.Fatalf("握手帧=%x", okBytes)
	}
	status, meta, err := ReadTCPHandshake(bytes.NewReader(okBytes))
	if err != nil || status != TCPHandshakeOK || string(meta) != `{"request_id":"r1"}` {
		t.Fatalf("status=%d meta=%s err=%v", status, meta, err)
	}
	errBytes, err := EncodeTCPHandshake(TCPHandshakeError, []byte(`{"code":"TCP_TARGET_DENIED","message":"denied","retryable":false}`))
	if err != nil {
		t.Fatal(err)
	}
	if status, _, err = ReadTCPHandshake(bytes.NewReader(errBytes)); err != nil || status != TCPHandshakeError {
		t.Fatalf("status=%d err=%v", status, err)
	}
	if _, err := EncodeTCPHandshake(0x02, nil); !errors.Is(err, ErrInvalidTCPHandshake) {
		t.Fatalf("非法状态: %v", err)
	}
	if _, _, err := ReadTCPHandshake(bytes.NewReader([]byte{0x02, 0, 0, 0, 2, '{', '}'})); !errors.Is(err, ErrInvalidTCPHandshake) {
		t.Fatalf("非法状态读取: %v", err)
	}
}

func TestInternalFrames(t *testing.T) {
	data, err := EncodeInternalFrame(InternalFrameData, []byte("abc"))
	if err != nil || string(data) != "\x00abc" {
		t.Fatalf("data=%x err=%v", data, err)
	}
	kind, payload, err := DecodeInternalFrame(data)
	if err != nil || kind != InternalFrameData || string(payload) != "abc" {
		t.Fatalf("kind=%d payload=%q err=%v", kind, payload, err)
	}
	fin, err := EncodeInternalFrame(InternalFrameFIN, nil)
	if err != nil || len(fin) != 1 || fin[0] != InternalFrameFIN {
		t.Fatalf("fin=%x err=%v", fin, err)
	}
	if _, _, err := DecodeInternalFrame(nil); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("空帧: %v", err)
	}
	if _, err := EncodeInternalFrame(InternalFrameData, nil); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("空 DATA 编码应拒绝: %v", err)
	}
	if _, _, err := DecodeInternalFrame([]byte{InternalFrameData}); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("空 DATA 解码应拒绝: %v", err)
	}
	if _, err := EncodeInternalFrame(InternalFrameFIN, []byte{1}); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("FIN 负载: %v", err)
	}
	if _, _, err := DecodeInternalFrame([]byte{InternalFrameFIN, 1}); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("FIN 负载解码应拒绝: %v", err)
	}
	if _, err := EncodeInternalFrame(InternalFrameReset, []byte{1}); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("RESET 负载: %v", err)
	}
	if _, _, err := DecodeInternalFrame([]byte{InternalFrameReset, 1}); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("RESET 负载解码应拒绝: %v", err)
	}
	if _, err := EncodeInternalFrame(InternalFrameData, make([]byte, MaxInternalDataBytes)); err != nil {
		t.Fatalf("最大 DATA 负载应允许: %v", err)
	}
	if _, err := EncodeInternalFrame(InternalFrameData, make([]byte, MaxInternalDataBytes+1)); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("超限编码: %v", err)
	}
	if _, _, err := DecodeInternalFrame(append([]byte{InternalFrameData}, make([]byte, MaxInternalDataBytes+1)...)); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("超限解码: %v", err)
	}
	if _, err := EncodeInternalFrame(0x09, nil); !errors.Is(err, ErrInvalidInternalFrame) {
		t.Fatalf("未知类型: %v", err)
	}
}

func TestFileFramesGolden(t *testing.T) {
	meta := []byte(`{"op":"stat","path":"a.txt"}`)
	encoded, err := EncodeFileFrame(FileFrameMetadata, meta)
	if err != nil {
		t.Fatal(err)
	}
	if encoded[0] != FileFrameMetadata || binary.BigEndian.Uint32(encoded[1:5]) != uint32(len(meta)) {
		t.Fatalf("帧头=%x", encoded[:5])
	}
	if !bytes.Equal(encoded[5:], meta) {
		t.Fatal("元数据负载不匹配")
	}
	typ, payload, err := ReadFileFrame(bytes.NewReader(encoded))
	if err != nil || typ != FileFrameMetadata || !bytes.Equal(payload, meta) {
		t.Fatalf("typ=%d payload=%s err=%v", typ, payload, err)
	}

	data, err := EncodeFileFrame(FileFrameData, []byte("hello"))
	if err != nil || !bytes.Equal(data, []byte{2, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'}) {
		t.Fatalf("data=%x err=%v", data, err)
	}
	eof, err := EncodeFileFrame(FileFrameEOF, nil)
	if err != nil || !bytes.Equal(eof, []byte{3, 0, 0, 0, 0}) {
		t.Fatalf("eof=%x err=%v", eof, err)
	}
	typ, payload, err = ReadFileFrame(bytes.NewReader(eof))
	if err != nil || typ != FileFrameEOF || payload != nil {
		t.Fatalf("eof typ=%d payload=%v err=%v", typ, payload, err)
	}
}

func TestFileFrameErrors(t *testing.T) {
	if _, err := EncodeFileFrame(FileFrameMetadata, nil); !errors.Is(err, ErrInvalidFileFrame) {
		t.Fatalf("空 metadata: %v", err)
	}
	if _, err := EncodeFileFrame(FileFrameMetadata, []byte("not-json")); !errors.Is(err, ErrInvalidFileFrame) {
		t.Fatalf("非法 metadata JSON: %v", err)
	}
	if _, _, err := ReadFileFrame(bytes.NewReader([]byte{FileFrameMetadata, 0, 0, 0, 2, '[', ']'})); !errors.Is(err, ErrInvalidFileFrame) {
		t.Fatalf("读取非对象 metadata 应失败: %v", err)
	}
	if _, err := EncodeFileFrame(FileFrameMetadata, make([]byte, MaxFileMetaBytes+1)); !errors.Is(err, ErrInvalidFileFrame) {
		t.Fatalf("metadata 超限: %v", err)
	}
	if _, err := EncodeFileFrame(FileFrameData, nil); !errors.Is(err, ErrInvalidFileFrame) {
		t.Fatalf("空 data: %v", err)
	}
	if _, err := EncodeFileFrame(FileFrameData, make([]byte, MaxFileDataBytes+1)); !errors.Is(err, ErrInvalidFileFrame) {
		t.Fatalf("data 超限: %v", err)
	}
	if _, err := EncodeFileFrame(FileFrameEOF, []byte{1}); !errors.Is(err, ErrInvalidFileFrame) {
		t.Fatalf("EOF 带负载: %v", err)
	}
	if _, err := EncodeFileFrame(0x09, []byte{1}); !errors.Is(err, ErrInvalidFileFrame) {
		t.Fatalf("未知类型: %v", err)
	}
	// 读取时拒绝超过 Data 上限的长度。
	hdr := []byte{FileFrameData, 0, 4, 0, 1}
	if _, _, err := ReadFileFrame(bytes.NewReader(hdr)); !errors.Is(err, ErrInvalidFileFrame) {
		t.Fatalf("读取超限 data: %v", err)
	}
	// 截断负载应返回 EOF。
	if _, _, err := ReadFileFrame(bytes.NewReader([]byte{FileFrameData, 0, 0, 0, 5, 'a'})); err == nil {
		t.Fatal("截断负载应失败")
	}
}

func TestExecBinaryFrames(t *testing.T) {
	frame, err := EncodeExecBinaryFrame(ExecStreamStdin, []byte("ls\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frame, []byte{0x00, 'l', 's', '\n'}) {
		t.Fatalf("frame=%x", frame)
	}
	id, data, err := DecodeExecBinaryFrame(frame)
	if err != nil || id != ExecStreamStdin || string(data) != "ls\n" {
		t.Fatalf("id=%d data=%q err=%v", id, data, err)
	}
	if _, _, err := DecodeExecBinaryFrame([]byte{0x03, 'x'}); !errors.Is(err, ErrInvalidExecStreamID) {
		t.Fatalf("非法流标识: %v", err)
	}
	if _, _, err := DecodeExecBinaryFrame(nil); !errors.Is(err, ErrInvalidExecFrame) {
		t.Fatalf("空帧: %v", err)
	}
	if _, err := EncodeExecBinaryFrame(ExecStreamStdout, make([]byte, ExecDataPayloadMax)); err != nil {
		t.Fatalf("最大负载应允许: %v", err)
	}
	if _, err := EncodeExecBinaryFrame(ExecStreamStdout, make([]byte, ExecDataPayloadMax+1)); !errors.Is(err, ErrExecMessageTooLarge) {
		t.Fatalf("超限负载: %v", err)
	}
	if _, _, err := DecodeExecBinaryFrame(make([]byte, MaxExecMessageBytes+1)); !errors.Is(err, ErrExecMessageTooLarge) {
		t.Fatalf("超限消息: %v", err)
	}
}

func TestExecControls(t *testing.T) {
	resize, err := NewResizeControl(120, 40)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeExecControl(resize)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"type":"resize","cols":120,"rows":40}` {
		t.Fatalf("resize=%s", raw)
	}
	typ, err := DecodeExecControl(raw)
	if err != nil || typ != "resize" {
		t.Fatalf("typ=%q err=%v", typ, err)
	}
	if _, err := NewResizeControl(0, 24); !errors.Is(err, ErrInvalidExecControl) {
		t.Fatalf("越界 resize: %v", err)
	}
	for _, tc := range []struct {
		name string
		msg  any
		want string
	}{
		{"exit", ExitControl{Type: "exit", Code: 0}, "exit"},
		{"error", ErrorControl{Type: "error", Code: "AGENT_UNAVAILABLE", Message: "down"}, "error"},
	} {
		raw, err := EncodeExecControl(tc.msg)
		if err != nil {
			t.Fatalf("%s 编码: %v", tc.name, err)
		}
		typ, err := DecodeExecControl(raw)
		if err != nil || typ != tc.want {
			t.Fatalf("%s typ=%q err=%v", tc.name, typ, err)
		}
	}
	for _, raw := range [][]byte{
		[]byte(`{"type":"resize","cols":80,"rows":24,"extra":1}`),
		[]byte(`{"type":"resize","cols":0,"rows":24}`),
		[]byte(`{"type":"resize","cols":80,"rows":24}{"type":"resize","cols":80,"rows":24}`),
		[]byte(`{"type":"resize","cols":80,"rows":24} []`),
		[]byte(`{"type":"exit","code":256}`),
		[]byte(`{"type":"exit","code":0}{"x":1}`),
		[]byte(`{"type":"unknown"}`),
		[]byte(`[]`),
		[]byte(`{"type":"error","message":"missing code"}`),
		[]byte(`{"type":"error","code":"X","message":"m"} trailing`),
		{0xff, 0xfe},
	} {
		if _, err := DecodeExecControl(raw); err == nil {
			t.Fatalf("应拒绝 %s", raw)
		}
	}
	for _, v := range []any{
		map[string]any{"type": "resize", "cols": 80, "rows": 24},
		`{"type":"resize","cols":80,"rows":24}`,
		struct {
			Type string `json:"type"`
		}{Type: "resize"},
		&ResizeControl{Type: "resize", Cols: 80, Rows: 24},
		nil,
	} {
		if _, err := EncodeExecControl(v); !errors.Is(err, ErrInvalidExecControl) {
			t.Fatalf("应拒绝非受支持控制类型 %T: %v", v, err)
		}
	}
	big := ErrorControl{Type: "error", Code: "X", Message: strings.Repeat("a", MaxExecControlBytes)}
	if _, err := EncodeExecControl(big); !errors.Is(err, ErrExecControlTooLarge) {
		t.Fatalf("超限控制消息: %v", err)
	}
	if _, err := EncodeExecControl(ExitControl{Type: "exit", Code: 300}); !errors.Is(err, ErrInvalidExecControl) {
		t.Fatalf("非法 exit code: %v", err)
	}
	if _, err := EncodeExecControl(ErrorControl{Type: "error"}); !errors.Is(err, ErrInvalidExecControl) {
		t.Fatalf("空 error code: %v", err)
	}
	if _, err := DecodeExecControl(make([]byte, MaxExecControlBytes+1)); !errors.Is(err, ErrExecControlTooLarge) {
		t.Fatalf("读取超限控制消息: %v", err)
	}
}

func TestLegacyResizeRecognition(t *testing.T) {
	r, ok := DecodeLegacyResize([]byte(`{"type":"resize","cols":80,"rows":24}`))
	if !ok || r.Cols != 80 || r.Rows != 24 {
		t.Fatalf("ok=%v r=%+v", ok, r)
	}
	r, ok = DecodeLegacyResize([]byte("  {\n \"type\": \"resize\", \"cols\": 100, \"rows\": 30 }\n"))
	if !ok || r.Cols != 100 || r.Rows != 30 {
		t.Fatalf("带空白 resize ok=%v r=%+v", ok, r)
	}
	for _, frame := range []string{
		`ls -la`,
		`{"type":"resize","cols":80,"rows":24,"extra":true}`,
		`{"type":"resize","cols":0,"rows":24}`,
		`{"type":"other","cols":80,"rows":24}`,
		`{"type":"resize"}`,
		`{not-json}`,
	} {
		if _, ok := DecodeLegacyResize([]byte(frame)); ok {
			t.Fatalf("%s 不应识别为 resize 控制帧", frame)
		}
	}
}
