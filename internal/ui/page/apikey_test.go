package page

import (
	"bytes"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ui/primitive"
)

func TestAPIKeyViewModelMaskingStatusAndPermissionOptions(t *testing.T) {
	if got := APIKeyMaskedPrefix("cnx_12345678"); got != "cnx_12345678…" {
		t.Fatalf("mask = %q", got)
	}
	now := core.Millis(1766830000000)
	keyID := "019bf3d0-7c8a-7b2e-9a41-000000000010"
	rows := APIKeyRows([]identity.APIKey{
		{
			ID: keyID, Scope: authz.APIKeyScopePersonal, Name: "Active", TokenPrefix: "cnx_12345678",
			Permissions: []string{"container:list"}, ExpiresAt: now.Add(identity.APIKeyDefaultTTL), CreatedAt: now,
		},
		{
			ID: keyID, Scope: authz.APIKeyScopePersonal, Name: "Revoked", TokenPrefix: "cnx_12345678",
			ExpiresAt: now.Add(identity.APIKeyDefaultTTL), RevokedAt: now,
		},
		{
			ID: keyID, Scope: authz.APIKeyScopePersonal, Name: "Expired", TokenPrefix: "cnx_12345678",
			ExpiresAt: now.Add(-1000),
		},
	}, "en", now, "/profile/api-keys", true)
	if len(rows) != 3 || rows[0].StatusKey != "active" || rows[1].StatusKey != "revoked" || rows[2].StatusKey != "expired" {
		t.Fatalf("status rows = %+v", rows)
	}
	if rows[0].TokenPrefix != "cnx_12345678…" || !rows[0].CanRevoke ||
		rows[0].RevokeAction != "/profile/api-keys/"+keyID+"/revoke" ||
		rows[1].CanRevoke || rows[2].CanRevoke {
		t.Fatalf("row action/mask wrong: %+v", rows)
	}

	personal := PersonalPermissionOptions([]string{"container:list"}, "en")
	if len(personal) != len(authz.AllActions()) {
		t.Fatalf("personal options = %d", len(personal))
	}
	for _, opt := range personal {
		if opt.Disabled {
			t.Fatalf("personal option disabled: %+v", opt)
		}
		if opt.Expression == "container:list" && !opt.Checked {
			t.Fatal("selected permission not checked")
		}
	}

	grantable := []string{"container:list", "team:read"}
	team := TeamPermissionOptions(grantable, []string{"container:list"}, "zh-CN")
	byExpr := map[string]PermissionOptionView{}
	for _, opt := range team {
		byExpr[opt.Expression] = opt
	}
	if _, wildcard := byExpr["*"]; wildcard {
		t.Fatal("wildcard * must not appear in team permission options")
	}
	for _, forbidden := range []string{"user:list", "user:create", "environment:manage", "config:share", "secret:share", "settings:read"} {
		if !byExpr[forbidden].Disabled {
			t.Errorf("team forbidden action %s enabled", forbidden)
		}
		if !strings.Contains(byExpr[forbidden].Label, "不可授予") {
			t.Errorf("team forbidden action %s missing localized hint", forbidden)
		}
	}
	for _, allowed := range grantable {
		if byExpr[allowed].Disabled {
			t.Errorf("team grantable action %s disabled", allowed)
		}
	}
	if !byExpr["container:list"].Checked {
		t.Fatal("team selected permission not checked")
	}
}

func TestAPIKeySectionTemplatesSafetyAndAccessibility(t *testing.T) {
	ctx := authzTestContext("en")
	now := core.NowMillis()
	section := APIKeySectionView{
		Scope:             "personal",
		SectionID:         APIKeysSectionID,
		Title:             "Personal API Keys",
		SectionHint:       "hint",
		FormID:            PersonalAPIKeyFormID,
		Action:            "/profile/api-keys",
		CSRF:              "csrf-token",
		ListID:            PersonalAPIKeyListID,
		PermissionOptions: PersonalPermissionOptions([]string{"container:list"}, "en"),
		ExpiresLocal:      DefaultAPIKeyExpiresLocal(now.Time()),
		ExpiresHelp:       "UTC datetime",
		CanManage:         true,
		Items: APIKeyRows([]identity.APIKey{{
			ID: "019bf3d0-7c8a-7b2e-9a41-000000000010", Name: "<img src=x onerror=alert(1)>",
			TokenPrefix: "cnx_12345678", Permissions: []string{"container:list"},
			ExpiresAt: now.Add(identity.APIKeyDefaultTTL),
		}}, "en", now, "/profile/api-keys", true),
		Errors: &primitive.FormErrorsProps{
			FormID: PersonalAPIKeyFormID, ErrorCode: "VALIDATION_ERROR",
			Fields: []primitive.FieldErrorView{{Field: "name", Code: "required", Message: "Name: Required.", Anchor: "personal-api-key-form-name"}},
		},
	}
	var buf bytes.Buffer
	if err := PersonalAPIKeysFragment(section).Render(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, want := range []string{
		`id="api-keys"`, `id="personal-api-key-form"`, `name="_csrf" value="csrf-token"`,
		`hx-status:422="swap:outerHTML target:#personal-api-key-form-errors"`,
		`hx-status:4xx="swap:outerHTML target:#personal-api-key-form-errors"`,
		`hx-disable="findAll button[type=submit], findAll input[type=submit]"`,
		`aria-invalid="true"`, `data-field="name"`, `data-dialog-open=`, `<dialog`,
		`cnx_12345678…`, `&lt;img src=x onerror=alert(1)&gt;`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("fragment missing %q", want)
		}
	}
	if strings.Contains(html, "<script") || strings.Contains(html, "<style") ||
		strings.Contains(html, `style="`) || strings.Contains(html, "hx-on") || strings.Contains(html, "token_hash") {
		t.Error("fragment contains unsafe construct or secret")
	}

	// 一次性令牌面板在 zh-CN 下本地化，且带可访问的复制/隐藏按钮。
	created := APIKeyCreatedView{
		PanelID: APIKeyCreatedPanelID, Name: "ci", Token: "cnx_" + strings.Repeat("A", 43),
		ExpiresText: "2027-01-01 00:00 UTC", Notice: "仅此一次", CopyLabel: "复制令牌",
		CopiedLabel: "已复制", CopyFailedLabel: "复制失败", DismissLabel: "隐藏令牌",
	}
	buf.Reset()
	if err := APIKeyCreatedPanel(created).Render(authzTestContext("zh-CN"), &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, `data-copy-token`) || !strings.Contains(out, `data-dismiss-token`) ||
		!strings.Contains(out, `data-token-value`) || !strings.Contains(out, created.Token) {
		t.Fatalf("created panel missing copy/dismiss affordances: %s", out)
	}
	if strings.Contains(out, `style="`) || strings.Contains(out, "<script") || strings.Contains(out, "hx-on") {
		t.Fatal("created panel unsafe")
	}
}
