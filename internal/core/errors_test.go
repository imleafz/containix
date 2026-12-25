package core

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestCodeTableExact(t *testing.T) {
	want := map[Code]int{
		CodeOK:                          200,
		CodeBatchPartialFailure:         200,
		CodeInvalidRequest:              400,
		CodeInvalidCursor:               400,
		CodeUnauthenticated:             401,
		CodeForbidden:                   403,
		CodeCSRFailed:                   403,
		CodeElevationRequired:           403,
		CodeFeatureDisabled:             403,
		CodeOperationNotAllowed:         403,
		CodeScanPolicyBlocked:           403,
		CodeQuotaExceeded:               403,
		CodeNotFound:                    404,
		CodeMethodNotAllowed:            405,
		CodeConflict:                    409,
		CodeVersionConflict:             409,
		CodeIdempotencyKeyReused:        409,
		CodeTOTPAlreadyEnabled:          409,
		CodeAgentOwnershipConflict:      409,
		CodePreconditionFailed:          412,
		CodePayloadTooLarge:             413,
		CodeNodeFileTooLarge:            413,
		CodeUnsupportedMediaType:        415,
		CodeValidationError:             422,
		CodeGitSourceDeferred:           422,
		CodeAgentUpgradeIncompatible:    422,
		CodeRBACDangerousRules:          422,
		CodePreconditionRequired:        428,
		CodeRateLimitExceeded:           429,
		CodeInternalError:               500,
		CodeIdentityProviderUnreachable: 502,
		CodeServiceUnavailable:          503,
		CodeAgentUnavailable:            503,
		CodeInternalForwardUnavailable:  503,
		CodeScanUnavailable:             503,
		CodeHelmAgentModeUnsupported:    503,
		CodeInsufficientStorage:         507,
	}
	got := AllCodes()
	if len(got) != len(want) {
		t.Fatalf("got %d codes, want %d: %v", len(got), len(want), got)
	}
	if !slices.IsSorted(got) {
		t.Fatal("AllCodes not sorted")
	}
	for code, status := range want {
		if c := code.HTTPStatus(); c != status {
			t.Errorf("%s status = %d, want %d", code, c, status)
		}
		if !code.IsKnown() || code.DefaultMessage() == "" {
			t.Errorf("%s not known or empty default message", code)
		}
	}
	if Code("UNKNOWN_CODE").HTTPStatus() != http.StatusInternalServerError {
		t.Fatal("unknown code must fail closed to 500")
	}
	if !CodeOK.IsSuccess() || !CodeBatchPartialFailure.IsSuccess() || CodeValidationError.IsSuccess() {
		t.Fatal("success code classification broken")
	}
	if CodeNotFound.DefaultMessage() != "Not found." {
		t.Fatalf("404 message = %q", CodeNotFound.DefaultMessage())
	}
	if len(AllFieldErrorCodes()) != 12 {
		t.Fatalf("field error codes = %d", len(AllFieldErrorCodes()))
	}
	for _, c := range AllFieldErrorCodes() {
		if !c.IsKnown() {
			t.Errorf("field code %s not known", c)
		}
	}
	if FieldErrorCode("made_up").IsKnown() {
		t.Fatal("unknown field code accepted")
	}
}

func TestErrorWrappingAndClassification(t *testing.T) {
	sentinel := errors.New("db: connection refused: password=secret")
	err := Wrap(CodeServiceUnavailable, sentinel, WithRetryAfter(2))
	if !errors.Is(err, sentinel) || !errors.Is(err, CodeServiceUnavailable) {
		t.Fatal("errors.Is broken")
	}
	if !errors.Is(err, &Error{Code: CodeServiceUnavailable}) {
		t.Fatal("errors.Is with *Error target broken")
	}
	if errors.Is(err, CodeNotFound) || errors.Is(err, (*Error)(nil)) {
		t.Fatal("wrong code or typed nil matched")
	}
	var appErr *Error
	if !errors.As(err, &appErr) || appErr.RetryAfter != 2 {
		t.Fatal("errors.As broken")
	}
	if CodeOf(err) != CodeServiceUnavailable || HTTPStatusOf(err) != 503 {
		t.Fatal("CodeOf/HTTPStatusOf broken")
	}
	if CodeOf(nil) != CodeOK || HTTPStatusOf(nil) != 200 {
		t.Fatal("nil classification broken")
	}
	if CodeOf(sentinel) != CodeInternalError {
		t.Fatal("plain error classification broken")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("Error() leaked cause: %q", err.Error())
	}
	wrapped := fmt.Errorf("request failed: %w", err)
	if !errors.Is(wrapped, CodeServiceUnavailable) || CodeOf(wrapped) != CodeServiceUnavailable {
		t.Fatal("wrapped chain classification broken")
	}
}

func TestErrorHeadersAndOptions(t *testing.T) {
	e := New(CodeUnauthenticated, WithBearerChallenge())
	if got := e.Headers().Get("WWW-Authenticate"); got != BearerChallenge {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	if got := New(CodeUnauthenticated).Headers().Get("WWW-Authenticate"); got != "" {
		t.Fatal("Cookie 401 must not send Bearer challenge")
	}
	mna := New(CodeMethodNotAllowed, WithAllow("GET", "HEAD"))
	if got := mna.Headers().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("Allow = %q", got)
	}
	rl := New(CodeRateLimitExceeded, WithRetryAfter(0), WithRetryAfter(7))
	if got := rl.Headers().Get("Retry-After"); got != "7" {
		t.Fatalf("Retry-After = %q", got)
	}
	nf := New(CodeNotFound, WithMessage("user 42 missing"), WithData(ReasonData{"internal"}))
	if nf.Error() != "Not found." || nf.Data != nil {
		t.Fatalf("404 must be uniform, got %+v", nf)
	}
	if New(Code("UNKNOWN")).Code != CodeInternalError || New(CodeOK).Code != CodeInternalError {
		t.Fatal("New must fail closed on unknown/success codes")
	}
}

func TestNormalizeFieldErrors(t *testing.T) {
	fields := make([]FieldError, MaxFieldErrors+5)
	for i := range fields {
		fields[i] = FieldError{Field: fmt.Sprintf("f%03d", i), Code: FieldInvalidFormat}
	}
	fields[0] = FieldError{Field: "z", Code: FieldRequired}
	fields[1] = FieldError{Field: "a", Code: FieldOutOfRange}
	fields[2] = FieldError{Field: "a", Code: FieldInvalidFormat}
	got := NormalizeFieldErrors(fields)
	if len(got) != MaxFieldErrors {
		t.Fatalf("len = %d", len(got))
	}
	if got[0].Field != "a" || got[0].Code != FieldInvalidFormat || got[1].Code != FieldOutOfRange {
		t.Fatalf("sort broken: %+v", got[:3])
	}
	if got[len(got)-1].Field != "f100" {
		t.Fatalf("truncation boundary: %+v", got[len(got)-1])
	}
	ve := ValidationError(FieldError{"b", FieldRequired, "required"}, FieldError{"a", FieldInvalidFormat, "bad"})
	if !reflect.DeepEqual(FieldErrorsOf(ve), []FieldError{
		{Field: "a", Code: FieldInvalidFormat, Message: "bad"},
		{Field: "b", Code: FieldRequired, Message: "required"},
	}) {
		t.Fatalf("FieldErrorsOf = %+v", FieldErrorsOf(ve))
	}
	if FieldErrorsOf(New(CodeNotFound)) != nil {
		t.Fatal("non-validation error returned field errors")
	}
}
