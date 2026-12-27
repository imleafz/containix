package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

const (
	apiKeyPersonalRevokeBase = "/profile/api-keys"
	// oneTimeAPIKeyCookieTTL 是一次性明文展示的浏览器 60s UX 窗口（非服务端防重放保证）。
	oneTimeAPIKeyCookieTTL = 60 * time.Second
)

// apiKeyOnceMAC 以当前会话令牌为密钥对 "apikey-once:"+userID+":"+token 计算 HMAC-SHA256，
// 将一次性 Cookie 值与当前用户与会话强绑定，防止同浏览器另一用户/另一会话读取明文。
func apiKeyOnceMAC(sessionToken, userID, token string) []byte {
	mac := hmac.New(sha256.New, []byte(sessionToken))
	_, _ = mac.Write([]byte("apikey-once:" + userID + ":" + token))
	return mac.Sum(nil)
}

// SetOneTimeAPIKeyCookie 为非 htmx 创建成功（303 PRG）写入短时、会话绑定的一次性令牌 Cookie。
// __Host- 前缀要求 Path=/、无 Domain、Secure、HttpOnly、SameSite=Lax；令牌绝不进入 URL/日志/审计。
func SetOneTimeAPIKeyCookie(w http.ResponseWriter, r *http.Request, userID, token string) {
	if r == nil || userID == "" || !httpx.IsValidAPIKeyToken(token) {
		return
	}
	session, err := r.Cookie(identity.SessionCookieName)
	if err != nil || session.Value == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     identity.OneTimeAPIKeyCookieName,
		Value:    token + "." + hex.EncodeToString(apiKeyOnceMAC(session.Value, userID, token)),
		Path:     "/",
		MaxAge:   int(oneTimeAPIKeyCookieTTL.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ConsumeOneTimeAPIKeyCookie 无论 Cookie 是否存在/合法/绑定是否匹配一律清除（Max-Age=0 + 1970 Expires）；
// 仅在一次性 Cookie 的用户与会话 HMAC 与当前会话一致时才返回明文令牌，防止跨用户/跨会话泄露。
func ConsumeOneTimeAPIKeyCookie(w http.ResponseWriter, r *http.Request, userID string) string {
	identity.ClearCookie(w, identity.OneTimeAPIKeyCookieName, true)
	if r == nil || userID == "" {
		return ""
	}
	p, ok := sessionActor(r)
	if !ok || p.ActorID == "" || p.ActorID != userID {
		return ""
	}
	session, err := r.Cookie(identity.SessionCookieName)
	if err != nil || session.Value == "" {
		return ""
	}
	c, err := r.Cookie(identity.OneTimeAPIKeyCookieName)
	if err != nil {
		return ""
	}
	token, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !httpx.IsValidAPIKeyToken(token) {
		return ""
	}
	got, err := hex.DecodeString(sig)
	if err != nil || len(got) != sha256.Size {
		return ""
	}
	if !hmac.Equal(got, apiKeyOnceMAC(session.Value, userID, token)) {
		return ""
	}
	return token
}

// PersonalAPIKeyRedirectPath 返回个人密钥区块的同源锚点路径（303 PRG 目标）。
func PersonalAPIKeyRedirectPath() string {
	return "/profile#api-keys"
}

// TeamAPIKeyRedirectPath 返回团队密钥区块的同源锚点路径（303 PRG 目标）。
func TeamAPIKeyRedirectPath(teamID string) string {
	if !core.ValidateUUIDv7(teamID) {
		return ""
	}
	return page.TeamsAction(teamID) + "#" + page.TeamAPIKeysID
}

// ParseAPIKeyExpiresLocal 将 UTC 语义的 datetime-local 字符串解析为 UTC 毫秒；
// 空值表示使用 service 默认 90 天，业务上限与未来校验仍由 identity.Service 裁决。
func ParseAPIKeyExpiresLocal(raw string) (*core.Millis, *core.FieldError) {
	trimmed := trimAPIKeyString(raw)
	if trimmed == "" {
		return nil, nil
	}
	parsed, err := time.Parse(page.APIKeyDateTimeLocalFmt, trimmed)
	if err != nil || parsed.Format(page.APIKeyDateTimeLocalFmt) != trimmed {
		return nil, &core.FieldError{Field: "expires_at", Code: core.FieldInvalidFormat}
	}
	millis := core.MillisFromTime(parsed)
	return &millis, nil
}

func trimAPIKeyString(raw string) string {
	start, end := 0, len(raw)
	for start < end && (raw[start] == ' ' || raw[start] == '\t') {
		start++
	}
	for end > start && (raw[end-1] == ' ' || raw[end-1] == '\t') {
		end--
	}
	return raw[start:end]
}

// APIKeyCreatedViewModel 构造仅在创建当次响应中出现的一次性明文令牌展示视图。
func APIKeyCreatedViewModel(created identity.APIKeyCreated, locale string) *page.APIKeyCreatedView {
	expires := ""
	if !created.ExpiresAt.IsZero() {
		expires = created.ExpiresAt.Time().UTC().Format("2006-01-02 15:04 UTC")
	}
	return &page.APIKeyCreatedView{
		PanelID:         page.APIKeyCreatedPanelID,
		Name:            created.Name,
		Token:           created.Token,
		TokenPrefix:     created.TokenPrefix,
		ExpiresText:     expires,
		Notice:          i18n.TFor(locale, "apikeys.created_notice"),
		CopyLabel:       i18n.TFor(locale, "apikeys.copy"),
		CopiedLabel:     i18n.TFor(locale, "apikeys.copied"),
		CopyFailedLabel: i18n.TFor(locale, "apikeys.copy_failed"),
		DismissLabel:    i18n.TFor(locale, "apikeys.dismiss"),
	}
}

func apiKeyErrorKey(appErr *core.Error) string {
	if appErr == nil {
		return "authz.error.generic"
	}
	switch appErr.Code {
	case core.CodeForbidden:
		return "apikeys.error.forbidden"
	case core.CodeNotFound:
		return "authz.error.not_found"
	case core.CodeConflict, core.CodeVersionConflict, core.CodePreconditionFailed:
		return "apikeys.error.conflict"
	case core.CodeRateLimitExceeded:
		return "error.rate_limited"
	default:
		return "authz.error.generic"
	}
}

// APIKeyFragmentError 为 htmx 4xx 片段构造与 hx-status:4xx 目标 id 对齐的错误汇总。
func APIKeyFragmentError(locale, formID string, appErr *core.Error) primitive.FormErrorsProps {
	return page.AuthzConflictFragment(locale, formID, string(appErr.Code), apiKeyErrorKey(appErr), nil, nil)
}

// APIKeyFormErrorProps 为非 htmx 整页回退构造与表单错误容器对齐的错误汇总。
func APIKeyFormErrorProps(locale, formID string, appErr *core.Error) *primitive.FormErrorsProps {
	fields := []core.FieldError(nil)
	if appErr != nil && appErr.Code == core.CodeValidationError {
		fields = appErr.Fields
	}
	props := page.AuthzConflictFragment(locale, formID, string(appErr.Code), apiKeyErrorKey(appErr), fields, page.APIKeyFieldLabels(locale))
	if appErr != nil && appErr.Code == core.CodeValidationError {
		props.Title = i18n.TFor(locale, "form.errors_title")
	}
	return &props
}

// PersonalAPIKeysSection 构造个人 API Key 区块视图（仅展示元数据与当前一次性令牌）。
func (d Deps) PersonalAPIKeysSection(ctx context.Context, csrf, locale, actorID string,
	created *identity.APIKeyCreated, name string, perms []string, expiresLocal string,
	formErrs *primitive.FormErrorsProps) (page.APIKeySectionView, bool) {
	if d.Identity == nil {
		return page.APIKeySectionView{}, false
	}
	now := core.NowMillis()
	list, appErr := d.Identity.ListAPIKeys(ctx, actorID, identity.ListAPIKeysInput{
		Scope: "personal", Limit: core.DefaultLimit,
	})
	if appErr != nil {
		return page.APIKeySectionView{}, false
	}
	if expiresLocal == "" {
		expiresLocal = page.DefaultAPIKeyExpiresLocal(now.Time())
	}
	var createdView *page.APIKeyCreatedView
	if created != nil {
		createdView = APIKeyCreatedViewModel(*created, locale)
	}
	return page.APIKeySectionView{
		Scope:               "personal",
		SectionID:           page.APIKeysSectionID,
		Title:               i18n.TFor(locale, "apikeys.personal_title"),
		SectionHint:         i18n.TFor(locale, "apikeys.personal_hint"),
		FormID:              page.PersonalAPIKeyFormID,
		Action:              apiKeyPersonalRevokeBase,
		CSRF:                csrf,
		ListID:              page.PersonalAPIKeyListID,
		Created:             createdView,
		Items:               page.APIKeyRows(list.Items, locale, now, apiKeyPersonalRevokeBase, true),
		EmptyTitle:          i18n.TFor(locale, "apikeys.empty.title"),
		EmptyDesc:           i18n.TFor(locale, "apikeys.empty.desc"),
		PermissionLabel:     i18n.TFor(locale, "apikeys.field.permissions"),
		PermissionHint:      i18n.TFor(locale, "apikeys.personal_permissions_hint"),
		PermissionOptions:   page.PersonalPermissionOptions(perms, locale),
		SelectedPermissions: perms,
		Name:                name,
		ExpiresLocal:        expiresLocal,
		ExpiresHelp:         i18n.TFor(locale, "apikeys.expires_help"),
		Errors:              formErrs,
		CanManage:           true,
	}, true
}

// TeamAPIKeysSection 构造团队 API Key 区块视图；issuer 无团队可授予权限时隐藏管理表单（fail-closed）。
func (d Deps) TeamAPIKeysSection(ctx context.Context, csrf, locale, teamID, actorID string,
	created *identity.APIKeyCreated, name string, perms []string, expiresLocal string,
	formErrs *primitive.FormErrorsProps) (page.APIKeySectionView, bool) {
	if d.Identity == nil {
		return page.APIKeySectionView{}, false
	}
	now := core.NowMillis()
	grantable, grantErr := d.Identity.GrantableTeamAPIKeyPermissions(ctx, actorID, teamID)
	if grantErr != nil {
		// 无团队授予权限（403/404）：整块隐藏，避免空表单/空列表误导，与 service 裁决一致。
		return page.APIKeySectionView{}, false
	}
	canManage := true
	list, appErr := d.Identity.ListAPIKeys(ctx, actorID, identity.ListAPIKeysInput{
		Scope: "team", TeamID: teamID, Limit: core.DefaultLimit,
	})
	if appErr != nil {
		return page.APIKeySectionView{}, false
	}
	items := list.Items
	if expiresLocal == "" {
		expiresLocal = page.DefaultAPIKeyExpiresLocal(now.Time())
	}
	var createdView *page.APIKeyCreatedView
	if created != nil {
		createdView = APIKeyCreatedViewModel(*created, locale)
	}
	base := teamAPIKeysRevokeBase(teamID)
	return page.APIKeySectionView{
		Scope:               "team",
		SectionID:           page.TeamAPIKeysID,
		Title:               i18n.TFor(locale, "apikeys.team_title"),
		SectionHint:         i18n.TFor(locale, "apikeys.team_hint"),
		FormID:              page.TeamAPIKeyFormID,
		Action:              teamAPIKeysAction(teamID),
		CSRF:                csrf,
		ListID:              page.TeamAPIKeyListID,
		Created:             createdView,
		Items:               page.APIKeyRows(items, locale, now, base, canManage),
		EmptyTitle:          i18n.TFor(locale, "apikeys.empty.title"),
		EmptyDesc:           i18n.TFor(locale, "apikeys.empty.desc"),
		PermissionLabel:     i18n.TFor(locale, "apikeys.field.permissions"),
		PermissionHint:      i18n.TFor(locale, "apikeys.team_permissions_hint"),
		PermissionOptions:   page.TeamPermissionOptions(grantable, perms, locale),
		SelectedPermissions: perms,
		Name:                name,
		ExpiresLocal:        expiresLocal,
		ExpiresHelp:         i18n.TFor(locale, "apikeys.expires_help"),
		TeamID:              teamID,
		Errors:              formErrs,
		CanManage:           canManage,
	}, true
}

func teamAPIKeysAction(teamID string) string {
	if !core.ValidateUUIDv7(teamID) {
		return ""
	}
	return page.TeamsAction(teamID) + "/api-keys"
}

func teamAPIKeysRevokeBase(teamID string) string {
	if !core.ValidateUUIDv7(teamID) {
		return ""
	}
	return page.TeamsAction(teamID) + "/api-keys"
}

func (d Deps) renderPersonalAPIKeysError(ctx context.Context, w http.ResponseWriter, r *http.Request,
	locale string, appErr *core.Error, name string, perms []string, expiresLocal string) {
	labels := page.APIKeyFieldLabels(locale)
	if htmxresp.IsPartial(r) {
		if appErr.Code == core.CodeValidationError {
			d.writeValidation(ctx, w, r, page.PersonalAPIKeyFormID, appErr.Fields, labels)
			return
		}
		summary := APIKeyFragmentError(locale, page.PersonalAPIKeyFormID, appErr)
		if err := htmxresp.Render(ctx, w, appErr.StatusCode(), primitive.FormErrors(summary)); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
		return
	}
	vm, ok := d.currentProfileVM(w, r, locale)
	if !ok {
		httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
		return
	}
	vm.APIKeys.Name = name
	vm.APIKeys.SelectedPermissions = perms
	vm.APIKeys.PermissionOptions = page.PersonalPermissionOptions(perms, locale)
	if expiresLocal != "" {
		vm.APIKeys.ExpiresLocal = expiresLocal
	}
	vm.APIKeys.Errors = APIKeyFormErrorProps(locale, page.PersonalAPIKeyFormID, appErr)
	shell, ok := d.shell(w, r, locale, i18n.T(ctx, "profile.title"))
	if !ok {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		return
	}
	vm.Alert = d.errorAlert(ctx, apiKeyErrorKey(appErr), appErr)
	d.render(ctx, w, r, appErr.StatusCode(), page.ProfileContent(vm), page.ProfilePage(shell, vm))
}

func personalAPIKeysCreateHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		if _, ok := sessionActor(r); !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		values, appErr := parseMultiForm(w, r, authFormMaxBytes, []string{"permissions"}, "name", "permissions", "expires_at")
		if appErr != nil {
			if appErr.Code == core.CodeValidationError {
				d.renderPersonalAPIKeysError(ctx, w, r, locale, appErr, "", nil, "")
				return
			}
			d.renderPersonalAPIKeysError(ctx, w, r, locale, appErr, "", nil, "")
			return
		}
		name := scalar(values, "name")
		perms := values["permissions"]
		expiresLocal := scalar(values, "expires_at")
		expiresAt, fieldErr := ParseAPIKeyExpiresLocal(expiresLocal)
		if fieldErr != nil {
			d.renderPersonalAPIKeysError(ctx, w, r, locale, core.ValidationError(*fieldErr), name, perms, expiresLocal)
			return
		}
		created, appErr := d.Identity.CreateAPIKey(ctx, sessionActorID(r), identity.CreateAPIKeyInput{
			Name:        name,
			Scope:       "personal",
			Permissions: perms,
			ExpiresAt:   expiresAt,
		})
		if appErr != nil {
			d.renderPersonalAPIKeysError(ctx, w, r, locale, appErr, name, perms, expiresLocal)
			return
		}
		if htmxresp.IsPartial(r) {
			csrf := d.csrf(w, r)
			section, sectionOK := d.PersonalAPIKeysSection(ctx, csrf, locale, sessionActorID(r), &created, "", nil, "", nil)
			if !sectionOK {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			if err := htmxresp.SetTrigger(w, http.StatusOK, map[string]any{
				"containix-toast": map[string]any{"level": "success", "message": i18n.T(ctx, "apikeys.created_toast")},
			}); err != nil {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			if err := htmxresp.WritePartials(ctx, w, http.StatusOK, nil, []htmxresp.Partial{
				{Target: "#" + page.APIKeysSectionID, Swap: "outerHTML", Content: page.PersonalAPIKeysFragment(section)},
			}); err != nil {
				w.Header().Del("HX-Trigger")
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			}
			return
		}
		// 非 htmx 成功按 API 契约 §6.1/ADR 0020 返回 303 PRG，一次性明文经短时
		// HttpOnly Secure Cookie 在重定向后的 GET 中展示一次并立即清除，杜绝刷新重复创建。
		SetOneTimeAPIKeyCookie(w, r, sessionActorID(r), created.Token)
		successRedirect(w, r, PersonalAPIKeyRedirectPath())
	}
}

func personalAPIKeysRevokeHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		if _, ok := sessionActor(r); !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		if _, appErr := parseForm(w, r, authFormMaxBytes); appErr != nil {
			d.renderPersonalAPIKeyRevokeError(ctx, w, r, locale, appErr, r.PathValue("id"))
			return
		}
		keyID := r.PathValue("id")
		if appErr := d.Identity.RevokeAPIKey(ctx, sessionActorID(r), keyID); appErr != nil {
			d.renderPersonalAPIKeyRevokeError(ctx, w, r, locale, appErr, keyID)
			return
		}
		if !htmxresp.IsPartial(r) {
			successRedirect(w, r, "/profile#api-keys")
			return
		}
		csrf := d.csrf(w, r)
		section, ok := d.PersonalAPIKeysSection(ctx, csrf, locale, sessionActorID(r), nil, "", nil, "", nil)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		if err := htmxresp.SetTrigger(w, http.StatusOK, map[string]any{
			"containix-toast": map[string]any{"level": "success", "message": i18n.T(ctx, "apikeys.revoked_toast")},
		}); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		if err := htmxresp.WritePartials(ctx, w, http.StatusOK, nil, []htmxresp.Partial{
			{Target: "#" + page.APIKeysSectionID, Swap: "outerHTML", Content: page.PersonalAPIKeysFragment(section)},
		}); err != nil {
			w.Header().Del("HX-Trigger")
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
	}
}

func (d Deps) renderPersonalAPIKeyRevokeError(ctx context.Context, w http.ResponseWriter, r *http.Request, locale string, appErr *core.Error, keyID string) {
	dialogFormID := "apikeys-revoke-" + page.SanitizeID(keyID) + "-dialog-form"
	if htmxresp.IsPartial(r) {
		summary := APIKeyFragmentError(locale, dialogFormID, appErr)
		if err := htmxresp.Render(ctx, w, appErr.StatusCode(), primitive.FormErrors(summary)); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
		return
	}
	vm, ok := d.currentProfileVM(w, r, locale)
	if !ok {
		httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
		return
	}
	shell, ok := d.shell(w, r, locale, i18n.T(ctx, "profile.title"))
	if !ok {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		return
	}
	vm.Alert = d.errorAlert(ctx, apiKeyErrorKey(appErr), appErr)
	d.render(ctx, w, r, appErr.StatusCode(), page.ProfileContent(vm), page.ProfilePage(shell, vm))
}
