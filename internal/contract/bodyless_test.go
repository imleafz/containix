package contract_test

import (
	"net/http"
	"testing"

	"github.com/imleafz/containix/internal/contract"
)

func TestBodylessSuccessResponsesOmitContent(t *testing.T) {
	doc := testDocument(t)
	for _, path := range []string{"/api/v1/auth/logout", "/api/v1/auth/logout-all"} {
		op, ok := doc.Paths[path]["post"]
		if !ok {
			t.Fatalf("missing operation POST %s", path)
		}
		resp, ok := op.Responses["204"].(contract.ResponseSpec)
		if !ok || len(resp.Content) != 0 {
			t.Fatalf("%s 204 must omit content, got %+v", path, op.Responses["204"])
		}
		in := contract.ResponseInput{
			Method: http.MethodPost, Path: path, Status: http.StatusNoContent,
			Headers: http.Header{"X-Request-Id": {fixedRequestID}},
		}
		if err := doc.ValidateResponse(in); err != nil {
			t.Fatalf("%s 204 empty body rejected: %v", path, err)
		}
		nonEmpty := contract.ResponseInput{
			Method: http.MethodPost, Path: path, Status: http.StatusNoContent,
			Headers: http.Header{"X-Request-Id": {fixedRequestID}},
			Body:    []byte(`{"success":true}`),
		}
		if err := doc.ValidateResponse(nonEmpty); err == nil {
			t.Fatalf("%s 204 with body must be rejected", path)
		}
	}
	// 201 register 仍必须声明响应体与 Location 头。
	register := doc.Paths["/api/v1/auth/register"]["post"]
	resp201, ok := register.Responses["201"].(contract.ResponseSpec)
	if !ok || len(resp201.Content) == 0 {
		t.Fatalf("register 201 must declare content: %+v", register.Responses["201"])
	}
	if _, ok := resp201.Headers["Location"]; !ok {
		t.Fatalf("register 201 missing Location header: %+v", resp201.Headers)
	}
}
