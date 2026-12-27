package page

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
)

func authzTestContext(locale string) context.Context {
	return i18n.WithLocale(i18n.WithDefaultLocale(context.Background(), "en"), locale)
}

func TestAuthzViewModelRowsAndEscaping(t *testing.T) {
	ctx := authzTestContext("en")
	teamID := "019bf3d0-7c8a-7b2e-9a41-000000000001"
	userID := "019bf3d0-7c8a-7b2e-9a41-000000000002"
	roleID := "019bf3d0-7c8a-7b2e-9a41-000000000003"
	now := core.Millis(1766830000000)
	rows := TeamRows([]authzadmin.Team{{ID: teamID, Name: "<script>alert(1)</script>", Description: "desc", CreatedAt: now}}, "en")
	if len(rows) != 1 || rows[0].Href != TeamsAction(teamID) {
		t.Fatalf("team rows = %+v", rows)
	}
	var buf bytes.Buffer
	if err := TeamsPage(TeamsViewModel{Shell: layout.ShellProps{CSRF: "tok"}, Items: rows, CanCreate: true}).Render(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	if strings.Contains(html, "<script>alert(1)</script>") || !strings.Contains(html, "&lt;script&gt;") {
		t.Errorf("team name not escaped")
	}
	if strings.Contains(html, `style="`) || strings.Contains(html, "hx-on") || strings.Contains(html, "<style") {
		t.Errorf("unsafe inline construct in teams page")
	}
	if !strings.Contains(html, `hx-status:422="swap:outerHTML target:#team-create-form-errors"`) ||
		!strings.Contains(html, `hx-status:4xx="swap:outerHTML target:#team-create-form-errors"`) {
		t.Errorf("missing htmx 4 status targets")
	}
	if !strings.Contains(html, `name="_csrf" value="tok"`) {
		t.Errorf("missing hidden CSRF field")
	}
	members := TeamMemberRows([]authzadmin.TeamMember{
		{UserID: userID, Email: "u@example.com", DisplayName: "User", Role: "owner", Roles: []authzadmin.Role{{ID: roleID, Name: "Team Owner"}}},
	}, "en")
	if len(members) != 1 || members[0].RoleLabel != "owner" || members[0].TeamRoleIDs != roleID {
		t.Fatalf("member rows = %+v", members)
	}
	roleViews := RoleRows([]authzadmin.Role{{ID: roleID, Name: "Custom", Permissions: []string{"team:read"}}}, "zh-CN")
	if len(roleViews) != 1 || roleViews[0].ScopeLabel != "平台" {
		t.Errorf("localized role rows = %+v", roleViews)
	}
}

func TestAuthzConflictAndFieldLabelsBilingual(t *testing.T) {
	for _, tc := range []struct {
		locale, want string
		err          *core.Error
	}{
		{"en", "The last team owner cannot be removed or demoted.", core.New(core.CodeConflict, core.WithData(core.ReasonData{Reason: authzadmin.ReasonLastTeamOwner}))},
		{"zh-CN", "不能移除或降级最后一位团队所有者。", core.New(core.CodeConflict, core.WithData(core.ReasonData{Reason: authzadmin.ReasonLastTeamOwner}))},
		{"en", "A current ETag precondition is required. Refresh and retry.", core.New(core.CodePreconditionRequired)},
		{"zh-CN", "该角色仍被引用，无法删除。", core.New(core.CodeConflict, core.WithData(core.ReasonData{Reason: authzadmin.ReasonRoleInUse}))},
	} {
		key := AuthzErrorKey(tc.err)
		if got := i18n.TFor(tc.locale, key); got != tc.want {
			t.Errorf("locale %s error = %q, want %q", tc.locale, got, tc.want)
		}
		props := AuthzConflictFragment(tc.locale, "team-edit-form", string(tc.err.Code), key, nil, nil)
		if props.FormID != "team-edit-form" || len(props.Fields) != 1 || props.Fields[0].Message != tc.want {
			t.Errorf("conflict props = %+v", props)
		}
	}
	labels := AuthzFieldLabels("zh-CN")
	if labels["name"] != "名称" || labels["etag"] != "当前 ETag" || len(labels) < 20 {
		t.Errorf("zh-CN field labels = %+v", labels)
	}
}

func TestObjectAccessCardPlatformOnlyAndA11y(t *testing.T) {
	ctx := authzTestContext("en")
	props := ObjectAccessCardProps{
		EnvID:     "019bf3d0-7c8a-7b2e-9a41-000000000010",
		Kind:      "secret",
		ObjectID:  "secret-1",
		CSRF:      "tok",
		Ownership: &ObjectOwnershipView{OwnerType: "team", OwnerID: "019bf3d0-7c8a-7b2e-9a41-000000000011"},
		Shares:    []ObjectShareView{{ID: "share-1", GranteeType: "user", GranteeID: "019bf3d0-7c8a-7b2e-9a41-000000000012", Permission: "reference", DeleteHref: "/partials/objects/secret/secret-1/shares/share-1/delete"}},
		CanClaim:  true,
		CanShare:  true,
		ClaimErr:  &primitive.FormErrorsProps{FormID: ObjectAccessCardID("secret", "secret-1") + "-claim", Title: "errors", Fields: []primitive.FieldErrorView{{Field: "owner_id", Message: "Invalid"}}},
	}
	var buf bytes.Buffer
	if err := ObjectAccessCard(props).Render(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, want := range []string{
		`id="object-access-secret-secret-1"`,
		"platform channel role",
		"Shares grant reference rights only",
		`name="permission" value="reference"`,
		`data-field="owner_id"`,
		`aria-labelledby="object-access-secret-secret-1-title"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("object access card missing %q", want)
		}
	}
	if strings.Contains(html, `style="`) || strings.Contains(html, "<script") || strings.Contains(html, "hx-on") {
		t.Errorf("unsafe inline construct in object card")
	}
}
