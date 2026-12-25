package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"
)

func TestSecretAllOutputSurfacesRedacted(t *testing.T) {
	const plain = "cnx_SUPER_SECRET_TOKEN_987654321"
	s := NewSecret(plain)

	formatted := []string{
		fmt.Sprintf("%s", s), fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s),
		fmt.Sprintf("%#v", s), fmt.Sprintf("%q", s), fmt.Sprintf("%x", s),
		s.String(), s.GoString(),
	}
	for _, out := range formatted {
		if strings.Contains(out, plain) || strings.Contains(out, "SUPER_SECRET") {
			t.Fatalf("fmt leaked secret: %q", out)
		}
	}

	jsonOut, err := json.Marshal(struct {
		Token Secret `json:"token"`
	}{Token: s})
	if err != nil {
		t.Fatal(err)
	}
	if string(jsonOut) != `{"token":"[REDACTED]"}` {
		t.Fatalf("json leaked secret: %s", jsonOut)
	}
	textOut, err := s.MarshalText()
	if err != nil || string(textOut) != RedactedPlaceholder {
		t.Fatalf("MarshalText = %q, %v", textOut, err)
	}

	var slogBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&slogBuf, nil))
	logger.Info("auth", "token", s)
	if strings.Contains(slogBuf.String(), plain) || !strings.Contains(slogBuf.String(), RedactedPlaceholder) {
		t.Fatalf("slog JSON leaked secret: %s", slogBuf.String())
	}
	slogBuf.Reset()
	slog.New(slog.NewTextHandler(&slogBuf, nil)).Info("auth", "token", s)
	if strings.Contains(slogBuf.String(), plain) {
		t.Fatalf("slog Text leaked secret: %s", slogBuf.String())
	}

	var logBuf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(old)
	log.Printf("token=%v go=%#v json=%q", s, s, s)
	if strings.Contains(logBuf.String(), plain) {
		t.Fatalf("log leaked secret: %s", logBuf.String())
	}
}

func TestSecretOperations(t *testing.T) {
	const plain = "cnxe_enrollment-secret"
	s := NewSecret(plain)
	if s.IsEmpty() || s.Len() != len(plain) || s.Value() != plain {
		t.Fatal("Value/Len/IsEmpty broken")
	}
	copied := s.Bytes()
	if string(copied) != plain {
		t.Fatal("Bytes broken")
	}
	copied[0] = 'X'
	if s.Value() != plain {
		t.Fatal("Bytes did not return a copy")
	}
	if !s.Equal(NewSecret(plain)) || !s.EqualString(plain) || s.Equal(NewSecret("other")) {
		t.Fatal("Equal broken")
	}
	mutated := []byte(plain)
	fromBytes := SecretFromBytes(mutated)
	mutated[0] = 'X'
	if !fromBytes.EqualString(plain) {
		t.Fatal("SecretFromBytes did not copy")
	}
	s.Clear()
	if !s.IsEmpty() || s.Len() != 0 || s.Value() != "" || s.Equal(NewSecret(plain)) {
		t.Fatal("Clear broken")
	}

	var decoded Secret
	if err := json.Unmarshal([]byte(`"`+plain+`"`), &decoded); err != nil || !decoded.EqualString(plain) {
		t.Fatalf("UnmarshalJSON = %v, %v", decoded.Value(), err)
	}
	if raw, err := json.Marshal(decoded); err != nil || string(raw) != `"[REDACTED]"` {
		t.Fatalf("MarshalJSON after decode = %s, %v", raw, err)
	}
	nullSecret := NewSecret("x")
	if err := json.Unmarshal([]byte("null"), &nullSecret); err != nil || !nullSecret.IsEmpty() {
		t.Fatalf("null UnmarshalJSON = %v, %v", nullSecret.Value(), err)
	}
	if err := json.Unmarshal([]byte("123"), &nullSecret); err == nil {
		t.Fatal("non-string JSON accepted")
	}
}
