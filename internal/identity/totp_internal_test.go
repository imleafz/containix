package identity

import (
	"testing"
	"time"
)

func TestTOTPRFC6238VectorsAndWindowBoundaries(t *testing.T) {
	secret := []byte("12345678901234567890")

	// RFC 4226 HOTP 6 位测试向量（counter 0..9）。
	hotp := []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	}
	for counter, want := range hotp {
		if got := TOTPCodeForStep(secret, int64(counter)); got != want {
			t.Fatalf("HOTP counter %d = %q, want %q", counter, got, want)
		}
	}

	// RFC 6238 SHA1 测试向量（T0=0, X=30）对应 8 位码的后 6 位。
	vectors := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, v := range vectors {
		step := TOTPTimeStep(v.unix * 1000)
		if got := TOTPCodeForStep(secret, step); got != v.want {
			t.Fatalf("RFC6238 t=%d step=%d code=%q, want %q", v.unix, step, got, v.want)
		}
	}

	// 窗口边界：t-1/t/t+1 接受，t-2/t+2 拒绝。
	const nowStep = int64(100)
	nowMS := nowStep * TOTPPeriodMillis
	for _, delta := range []int64{-1, 0, 1} {
		code := TOTPCodeForStep(secret, nowStep+delta)
		step, ok := matchTOTPStep(secret, code, nowMS)
		if !ok || step != nowStep+delta {
			t.Fatalf("delta %d: matched=(%d,%v), want (%d,true)", delta, step, ok, nowStep+delta)
		}
	}
	for _, delta := range []int64{-2, 2} {
		code := TOTPCodeForStep(secret, nowStep+delta)
		if step, ok := matchTOTPStep(secret, code, nowMS); ok {
			t.Fatalf("delta %d unexpectedly matched step %d", delta, step)
		}
	}
	if _, ok := matchTOTPStep(secret, "12ab", nowMS); ok {
		t.Fatal("malformed code matched")
	}
	if _, ok := matchTOTPStep(secret, "12345", nowMS); ok {
		t.Fatal("short code matched")
	}
	// 步边界毫秒与 T0=0 对齐。
	if got := TOTPTimeStep(59_999); got != 1 {
		t.Fatalf("TOTPTimeStep(59999) = %d, want 1", got)
	}
	if got := TOTPTimeStep(60_000); got != 2 {
		t.Fatalf("TOTPTimeStep(60000) = %d, want 2", got)
	}

	// GenerateTOTPCode 与纯函数一致。
	code, err := GenerateTOTPCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0).UTC())
	if err != nil || code != "287082" {
		t.Fatalf("GenerateTOTPCode = (%q,%v), want 287082", code, err)
	}
	if _, err := GenerateTOTPCode("not-base32!", time.Now()); err == nil {
		t.Fatal("invalid base32 secret accepted")
	}
}

func TestTOTPSecretEncodingAndURI(t *testing.T) {
	secret := []byte("12345678901234567890")
	encoded := EncodeTOTPSecret(secret)
	if encoded != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Fatalf("EncodeTOTPSecret = %q", encoded)
	}
	if len(encoded) != 32 {
		t.Fatalf("encoded length = %d, want 32", len(encoded))
	}
	decoded, err := DecodeTOTPSecret(encoded)
	if err != nil || string(decoded) != string(secret) {
		t.Fatalf("DecodeTOTPSecret = (%q,%v)", decoded, err)
	}
	// 必须拒绝填充、小写/非规范编码与错误长度。
	for _, bad := range []string{
		encoded + "=", "gezdgnbvgy3tqojqgezdgnbvgy3tqojq", encoded[:31], "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ",
	} {
		if _, err := DecodeTOTPSecret(bad); err == nil {
			t.Fatalf("DecodeTOTPSecret(%q) succeeded, want error", bad)
		}
	}
	uri := BuildOTPAuthURI("user@example.com", encoded)
	want := "otpauth://totp/Containix:user@example.com?secret=" + encoded +
		"&issuer=Containix&algorithm=SHA1&digits=6&period=30"
	if uri != want {
		t.Fatalf("otpauth URI = %q, want %q", uri, want)
	}
}
