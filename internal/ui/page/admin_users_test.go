package page_test

import (
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

func TestAdminUsersViewModelHelpers(t *testing.T) {
	for _, locale := range []string{"en", "zh-CN"} {
		labels := page.AdminUsersFieldLabels(locale)
		for _, field := range []string{"email", "display_name", "password", "new_password", "new_password_confirm",
			"role_id", "role_ids", "_etag", "q", "status", "sort", "limit", "offset"} {
			got := labels[field]
			if got == "" || got == "validation.generic" || len(got) > 80 {
				t.Fatalf("%s missing/short label for %q: %q", locale, field, got)
			}
		}
		for _, notice := range []string{"created", "updated", "deleted", "enabled", "disabled",
			"password_reset", "role_assigned", "role_revoked", "totp_unbound"} {
			if msg := page.AdminUsersNotice(locale, notice); msg == "" || msg == "admin_users.notice."+notice {
				t.Fatalf("%s missing notice for %q", locale, notice)
			}
		}
		if msg := page.AdminUsersNotice(locale, "unknown"); msg != "" {
			t.Fatalf("%s unknown notice must be empty, got %q", locale, msg)
		}
	}
	views := primitive.TranslateFieldErrorsFor("en", []core.FieldError{
		{Field: "email", Code: core.FieldInvalidFormat},
	}, page.AdminUsersFieldLabels("en"), page.AdminUsersCreateFormID)
	if got := page.AdminUsersFieldError(views, "email"); got == "" {
		t.Fatal("missing localized email field error")
	}
	if props := page.AdminUsersFormErrorsProps(page.AdminUsersCreateFormID, "en", views); props == nil ||
		props.FormID != page.AdminUsersCreateFormID || props.ErrorCode != string(core.CodeValidationError) {
		t.Fatalf("unexpected form errors props: %+v", props)
	}
	if props := page.AdminUsersFormErrorsProps(page.AdminUsersCreateFormID, "en", nil); props != nil {
		t.Fatal("empty errors should render empty container, not error summary")
	}
	// 零值时间显式表示未知；非零值带 UTC 展示与 RFC3339 datetime。
	if display, dt := page.FormatAdminUserTime(core.Millis(0)); display != "" || dt != "" {
		t.Fatalf("zero millis must render empty, got %q %q", display, dt)
	}
	if display, dt := page.FormatAdminUserTime(core.Millis(1766868300000)); display == "" || dt == "" ||
		!strings.HasSuffix(display, "UTC") {
		t.Fatalf("non-zero millis formatting failed: %q %q", display, dt)
	}
}
