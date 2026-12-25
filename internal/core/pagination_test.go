package core

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestParseOffsetPage(t *testing.T) {
	cases := []struct {
		name      string
		limit     string
		offset    string
		wantLimit int
		wantOff   int
		wantField string
		wantCode  FieldErrorCode
	}{
		{"defaults", "", "", DefaultLimit, 0, "", ""},
		{"boundary max sum", "200", "9800", 200, 9800, "", ""},
		{"limit zero", "0", "", 0, 0, "limit", FieldOutOfRange},
		{"limit 201", "201", "", 0, 0, "limit", FieldOutOfRange},
		{"limit non-int", "abc", "", 0, 0, "limit", FieldInvalidFormat},
		{"offset negative", "50", "-1", 0, 0, "offset", FieldOutOfRange},
		{"offset non-int", "50", "1.5", 0, 0, "offset", FieldInvalidFormat},
		{"offset+limit too large", "200", "9801", 0, 0, "offset", FieldOutOfRange},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, errs := ParseOffsetPage(tc.limit, tc.offset)
			if tc.wantField == "" {
				if len(errs) != 0 || got.Limit != tc.wantLimit || got.Offset != tc.wantOff {
					t.Fatalf("got %+v, errs %+v", got, errs)
				}
				return
			}
			if len(errs) != 1 || errs[0].Field != tc.wantField || errs[0].Code != tc.wantCode {
				t.Fatalf("got errs %+v, want %s/%s", errs, tc.wantField, tc.wantCode)
			}
		})
	}
}

func TestOffsetAndCursorPaginationResponse(t *testing.T) {
	p := NewOffsetPagination(OffsetPageRequest{Limit: 50, Offset: 0}, 120, 50)
	if p.Mode != PaginationModeOffset || !p.HasMore || p.Total != 120 {
		t.Fatalf("offset pagination = %+v", p)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"mode":"offset","limit":50,"offset":0,"total":120,"has_more":true}` {
		t.Fatalf("offset json = %s", raw)
	}
	end := NewOffsetPagination(OffsetPageRequest{Limit: 50, Offset: 100}, 120, 20)
	if end.HasMore {
		t.Fatal("last page has_more must be false")
	}
	c := NewCursorPagination(50, "")
	if c.Mode != PaginationModeCursor || c.NextCursor != nil || c.HasMore {
		t.Fatalf("cursor pagination = %+v", c)
	}
	raw, err = json.Marshal(c)
	if err != nil || string(raw) != `{"mode":"cursor","limit":50,"next_cursor":null,"has_more":false}` {
		t.Fatalf("cursor json = %s, %v", raw, err)
	}
	c2 := NewCursorPagination(50, "abc")
	if c2.NextCursor == nil || *c2.NextCursor != "abc" || !c2.HasMore {
		t.Fatalf("next cursor = %+v", c2)
	}
}

func TestCursorTokenAndPayload(t *testing.T) {
	now := Millis(1769322085514)
	payload := CursorPayload{
		LastID:    MustUUIDv7().String(),
		Binding:   CursorBinding{PrincipalKind: "user", PrincipalID: "u", OperationID: "listEvents", Limit: 50}.Digest(),
		ExpiresAt: now.Add(DefaultCursorTTL),
	}
	raw, err := MarshalCursorPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 32)
	for i := range sig {
		sig[i] = byte(i)
	}
	token, err := EncodeCursorToken(raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateCursorFormat(token); err != nil {
		t.Fatalf("ValidateCursorFormat = %v", err)
	}
	version, gotPayload, gotSig, err := DecodeCursorToken(token)
	if err != nil || version != CursorTokenVersion || string(gotSig) != string(sig) {
		t.Fatalf("DecodeCursorToken = %d, %v", version, err)
	}
	decoded, err := UnmarshalCursorPayload(gotPayload, now)
	if err != nil || decoded != payload {
		t.Fatalf("UnmarshalCursorPayload = %+v, %v", decoded, err)
	}
	if _, err := UnmarshalCursorPayload(gotPayload, payload.ExpiresAt); !errors.Is(err, ErrInvalidCursor) {
		t.Fatal("expired cursor accepted")
	}
	for _, bad := range []string{"", "abc=", "a.b", string(make([]byte, MaxCursorLength+1))} {
		if err := ValidateCursorFormat(bad); !errors.Is(err, ErrInvalidCursor) {
			t.Errorf("ValidateCursorFormat(%q) = %v", bad, err)
		}
	}
	if _, _, _, err := DecodeCursorToken("YWJj"); !errors.Is(err, ErrInvalidCursor) {
		t.Fatal("short token accepted")
	}
}

type stubCursorSigner struct {
	sign   func(context.Context, CursorPayload) (string, error)
	verify func(context.Context, string) (CursorPayload, error)
}

func (s stubCursorSigner) Sign(ctx context.Context, p CursorPayload) (string, error) {
	return s.sign(ctx, p)
}
func (s stubCursorSigner) Verify(ctx context.Context, t string) (CursorPayload, error) {
	return s.verify(ctx, t)
}

func TestCursorSignerContract(t *testing.T) {
	signer := stubCursorSigner{
		sign: func(_ context.Context, p CursorPayload) (string, error) {
			return p.LastID, nil
		},
		verify: func(_ context.Context, tok string) (CursorPayload, error) {
			if tok == "bad" {
				return CursorPayload{}, ErrInvalidCursor
			}
			return CursorPayload{LastID: tok}, nil
		},
	}
	var iface CursorSigner = signer
	tok, err := iface.Sign(context.Background(), CursorPayload{LastID: "id"})
	if err != nil || tok != "id" {
		t.Fatalf("sign = %q, %v", tok, err)
	}
	if _, err := iface.Verify(context.Background(), "bad"); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("verify = %v", err)
	}
}

func TestCursorBindingDigest(t *testing.T) {
	b := CursorBinding{
		PrincipalKind: "user", PrincipalID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10",
		Scope: "env:1", OperationID: "listAudit", FilterDigest: "aa", SortDigest: "bb", Limit: 50,
	}
	digest := b.Digest()
	if digest != b.Digest() || len(digest) != 64 {
		t.Fatalf("digest = %q", digest)
	}
	modified := b
	modified.Limit = 51
	if modified.Digest() == b.Digest() {
		t.Fatal("binding digest ignored limit")
	}
}
