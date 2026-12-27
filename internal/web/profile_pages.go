package web

import (
	"context"
	"io"
	"net/http"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

func sessionActor(r *http.Request) (httpx.Principal, bool) {
	p, ok := httpx.PrincipalFromContext(r.Context())
	if !ok || !p.Authenticated() || p.Method != httpx.AuthMethodSession || p.ActorID == "" {
		return httpx.Principal{}, false
	}
	return p, true
}

func (d Deps) profileView(w http.ResponseWriter, r *http.Request, locale string, user identity.User) (page.ProfileView, bool) {
	shell, ok := d.shell(w, r, locale, i18n.TFor(locale, "profile.title"))
	if !ok {
		return page.ProfileView{}, false
	}
	vm := page.ProfileView{
		CSRF: shell.CSRF,
		User: page.ProfileUserView{
			Email: user.Email, DisplayName: user.DisplayName,
			AvatarURL: avatarSafeURL(user.AvatarURL), ETag: user.ETag(),
		},
		Notice: noticeFromQuery(r, locale),
	}
	if d.Identity != nil {
		if status, appErr := d.Identity.TOTPStatus(r.Context(), user.ID); appErr == nil {
			if status.Enabled {
				vm.TOTPState = "enabled"
			} else if status.Configured {
				vm.TOTPState = "pending"
			}
		}
		if sec, appErr := d.Identity.SecuritySettings(r.Context()); appErr == nil {
			vm.ShowTOTP = sec.OTPEnabled
		}
		section, ok := d.PersonalAPIKeysSection(r.Context(), shell.CSRF, locale, user.ID, nil, "", nil, "", nil)
		if !ok {
			return page.ProfileView{}, false
		}
		vm.APIKeys = section
	}
	return vm, true
}

func avatarSafeURL(raw *string) string {
	if raw == nil {
		return ""
	}
	return primitive.SafePath(*raw)
}

func profileGetHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		if d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		user, appErr := d.Identity.UserByID(r.Context(), p.ActorID)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		vm, ok := d.profileView(w, r, locale, user)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		if token := ConsumeOneTimeAPIKeyCookie(w, r, "/profile"); token != "" {
			vm.APIKeys.Created = page.OneTimeAPIKeyCreatedView(token, locale)
		}
		shell, _ := d.shell(w, r, locale, i18n.T(ctx, "profile.title"))
		d.render(ctx, w, r, http.StatusOK, page.ProfileContent(vm), page.ProfilePage(shell, vm))
	}
}

func profilePostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		labels := labelsFor(ctx, map[string]string{
			"display_name": "form.display_name", "email": "form.email",
			"_etag": "profile.stale",
		})
		if _, ok := sessionActor(r); !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		values, appErr := parseForm(w, r, authFormMaxBytes, "display_name", "email", "_etag")
		if appErr != nil {
			if appErr.Code == core.CodeValidationError {
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.ProfileFormID, core.ErrorFields(appErr), labels)
					return
				}
				vm, _ := d.currentProfileVM(w, r, locale)
				vm.InitialErrors = d.validationFields(ctx, core.ErrorFields(appErr), labels, page.ProfileFormID)
				d.renderFullProfile(ctx, w, r, http.StatusUnprocessableEntity, vm)
				return
			}
			d.renderProfileFormError(ctx, w, r, appErr, "toast.error")
			return
		}
		name, email := scalar(values, "display_name"), scalar(values, "email")
		var ifMatch *string
		if etag := scalar(values, "_etag"); etag != "" {
			ifMatch = &etag
		}
		user, appErr := d.Identity.UpdateProfile(r.Context(), sessionActorID(r), identity.ProfileUpdateInput{
			DisplayName: &name, Email: &email, IfMatch: ifMatch,
		})
		if appErr != nil {
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.ProfileFormID, core.ErrorFields(appErr), labels)
					return
				}
				vm, _ := d.currentProfileVM(w, r, locale)
				vm.User.DisplayName, vm.User.Email = name, email
				vm.InitialErrors = d.validationFields(ctx, core.ErrorFields(appErr), labels, page.ProfileFormID)
				d.renderFullProfile(ctx, w, r, http.StatusUnprocessableEntity, vm)
			case core.CodeVersionConflict, core.CodePreconditionFailed, core.CodePreconditionRequired:
				d.renderProfileFormError(ctx, w, r, appErr, "profile.stale")
			case core.CodeRateLimitExceeded:
				d.renderProfileFormError(ctx, w, r, appErr, "error.rate_limited")
			default:
				d.renderProfileFormError(ctx, w, r, appErr, "toast.error")
			}
			return
		}
		vm, ok := d.profileView(w, r, locale, user)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		if !htmxresp.IsPartial(r) {
			successRedirect(w, r, "/profile")
			return
		}
		setToast(w, r, i18n.T(ctx, "profile.saved"))
		d.render(ctx, w, r, http.StatusOK, page.ProfileFormFragment(vm), nil)
	}
}

func sessionActorID(r *http.Request) string {
	p, _ := sessionActor(r)
	return p.ActorID
}

func (d Deps) currentProfileVM(w http.ResponseWriter, r *http.Request, locale string) (page.ProfileView, bool) {
	user, appErr := d.Identity.UserByID(r.Context(), sessionActorID(r))
	if appErr != nil {
		return page.ProfileView{}, false
	}
	return d.profileView(w, r, locale, user)
}

func (d Deps) renderFullProfile(ctx context.Context, w http.ResponseWriter, r *http.Request, status int, vm page.ProfileView) {
	locale := d.locale(r)
	shell, ok := d.shell(w, r, locale, i18n.T(ctx, "profile.title"))
	if !ok {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		return
	}
	d.render(ctx, w, r, status, page.ProfileContent(vm), page.ProfilePage(shell, vm))
}

func (d Deps) renderProfileFormError(ctx context.Context, w http.ResponseWriter, r *http.Request, appErr *core.Error, key string) {
	locale := d.locale(r)
	vm, ok := d.currentProfileVM(w, r, locale)
	if !ok {
		httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
		return
	}
	vm.Alert = d.errorAlert(ctx, key, appErr)
	shell, ok := d.shell(w, r, locale, i18n.T(ctx, "profile.title"))
	if !ok {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		return
	}
	d.render(ctx, w, r, appErr.StatusCode(), page.ProfileFormFragment(vm), page.ProfilePage(shell, vm))
}

func passwordPostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		labels := labelsFor(ctx, map[string]string{
			"current_password": "form.current_password",
			"new_password":     "form.new_password",
			"totp_code":        "form.totp_code",
		})
		if _, ok := sessionActor(r); !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		vm := page.PasswordView{RequireTOTP: d.passwordRequiresTOTP(r)}
		renderFailure := func(status int, alert *primitive.AlertProps, fields []core.FieldError, formErrs []primitive.FieldErrorView) {
			vm.Alert, vm.InitialErrors = alert, formErrs
			shell, ok := d.shell(w, r, locale, i18n.T(ctx, "profile.title"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			vm.CSRF = shell.CSRF
			d.render(ctx, w, r, status, page.PasswordFormFragment(vm), page.PasswordPageFragment(shell, vm))
		}
		values, appErr := parseForm(w, r, authFormMaxBytes, "current_password", "new_password", "totp_code")
		if appErr != nil {
			if appErr.Code == core.CodeValidationError {
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.PasswordFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(http.StatusUnprocessableEntity, nil, core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.PasswordFormID))
				return
			}
			renderFailure(appErr.StatusCode(), d.errorAlert(ctx, "toast.error", appErr), nil, nil)
			return
		}
		_, appErr = d.Identity.ChangePassword(r.Context(), sessionActorID(r), identity.ChangePasswordInput{
			CurrentPassword: scalar(values, "current_password"),
			NewPassword:     scalar(values, "new_password"),
			TOTPCode:        scalar(values, "totp_code"),
		})
		if appErr != nil {
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.PasswordFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(http.StatusUnprocessableEntity, nil, core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.PasswordFormID))
			case core.CodeUnauthenticated:
				renderFailure(http.StatusUnauthorized, d.errorAlert(ctx, "profile.password_invalid", appErr), nil, nil)
			case core.CodeRateLimitExceeded:
				renderFailure(http.StatusTooManyRequests, d.errorAlert(ctx, "error.rate_limited", appErr), nil, nil)
			default:
				renderFailure(appErr.StatusCode(), d.errorAlert(ctx, "toast.error", appErr), nil, nil)
			}
			return
		}
		// 自助改密递增代际并吊销全部旧会话，不签发新会话，要求重新登录。
		d.Identity.ApplyAuthCookiesCleared(w)
		successRedirect(w, r, "/login?notice=password_changed")
	}
}

func (d Deps) passwordRequiresTOTP(r *http.Request) bool {
	if d.Identity == nil {
		return false
	}
	sec, appErr := d.Identity.SecuritySettings(r.Context())
	if appErr != nil || !sec.OTPEnabled {
		return false
	}
	status, totpErr := d.Identity.TOTPStatus(r.Context(), sessionActorID(r))
	return totpErr == nil && status.Enabled
}

func avatarUploadPostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		if _, ok := sessionActor(r); !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		vm := page.AvatarView{}
		avatarLabels := labelsFor(ctx, map[string]string{"avatar": "form.avatar"})
		renderFailure := func(status int, appErr *core.Error, key string) {
			vm.Alert = d.errorAlert(ctx, key, appErr)
			vm.FieldErrors = nil
			if appErr != nil && appErr.Code == core.CodeValidationError {
				vm.FieldErrors = d.validationFields(ctx, core.ErrorFields(appErr), avatarLabels, page.AvatarFormID)
			} else if appErr != nil && appErr.Code == core.CodePayloadTooLarge {
				// 413 同样在无 JS 场景输出 aria-invalid 与 aria-describedby（字段错误文本）。
				vm.FieldErrors = []primitive.FieldErrorView{{
					Field: "avatar", Code: string(core.CodePayloadTooLarge), Message: vm.Alert.Message,
					Anchor: primitive.FieldID(page.AvatarFormID, "avatar"),
				}}
			}
			shell, ok := d.shell(w, r, locale, i18n.T(ctx, "profile.title"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			vm.CSRF = shell.CSRF
			if cur, ok := d.currentProfileVM(w, r, locale); ok {
				vm.URL, vm.ETag = cur.User.AvatarURL, cur.User.ETag
			}
			d.render(ctx, w, r, status, page.AvatarCardFragment(vm), page.AvatarCardPageFragment(shell, vm))
		}
		_, appErr := parseForm(w, r, AvatarFormMaxBodyBytes, "avatar")
		if appErr != nil {
			key := "toast.error"
			if appErr.Code == core.CodePayloadTooLarge {
				key = "profile.avatar_too_large"
			}
			renderFailure(appErr.StatusCode(), appErr, key)
			return
		}
		file, _, err := r.FormFile("avatar")
		if err != nil {
			renderFailure(http.StatusUnprocessableEntity, core.ValidationError(core.FieldError{Field: "avatar", Code: core.FieldRequired}), "profile.avatar_invalid")
			return
		}
		defer func() { _ = file.Close() }()
		data, err := io.ReadAll(io.LimitReader(file, identity.MaxAvatarUploadBytes+1))
		if err != nil {
			renderFailure(http.StatusUnprocessableEntity, core.New(core.CodeInvalidRequest), "profile.avatar_invalid")
			return
		}
		if int64(len(data)) > identity.MaxAvatarUploadBytes {
			renderFailure(http.StatusRequestEntityTooLarge, core.New(core.CodePayloadTooLarge), "profile.avatar_too_large")
			return
		}
		user, appErr := d.Identity.UpdateAvatar(r.Context(), sessionActorID(r), data)
		if appErr != nil {
			key := "profile.avatar_invalid"
			switch appErr.Code {
			case core.CodePayloadTooLarge:
				key = "profile.avatar_too_large"
			case core.CodeUnsupportedMediaType:
				key = "profile.avatar_unsupported"
			case core.CodeRateLimitExceeded:
				key = "error.rate_limited"
			}
			renderFailure(appErr.StatusCode(), appErr, key)
			return
		}
		if !htmxresp.IsPartial(r) {
			successRedirect(w, r, "/profile")
			return
		}
		vm.URL, vm.ETag = avatarSafeURL(user.AvatarURL), user.ETag()
		vm.CSRF = d.csrf(w, r)
		setToast(w, r, i18n.T(ctx, "profile.avatar_updated"))
		d.render(ctx, w, r, http.StatusOK, page.AvatarCardFragment(vm), nil)
	}
}

func avatarDeletePostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		if _, ok := sessionActor(r); !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		vm := page.AvatarView{}
		renderFailure := func(status int, appErr *core.Error, key string) {
			vm.Alert = d.errorAlert(ctx, key, appErr)
			shell, ok := d.shell(w, r, locale, i18n.T(ctx, "profile.title"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			vm.CSRF = shell.CSRF
			if cur, ok := d.currentProfileVM(w, r, locale); ok {
				vm.URL, vm.ETag = cur.User.AvatarURL, cur.User.ETag
			}
			d.render(ctx, w, r, status, page.AvatarCardFragment(vm), page.AvatarCardPageFragment(shell, vm))
		}
		values, appErr := parseForm(w, r, authFormMaxBytes, "_etag")
		if appErr != nil {
			renderFailure(appErr.StatusCode(), appErr, "toast.error")
			return
		}
		var ifMatch *string
		if etag := scalar(values, "_etag"); etag != "" {
			ifMatch = &etag
		}
		user, appErr := d.Identity.DeleteAvatar(r.Context(), sessionActorID(r), ifMatch)
		if appErr != nil {
			key := "toast.error"
			switch appErr.Code {
			case core.CodeVersionConflict, core.CodePreconditionFailed, core.CodePreconditionRequired:
				key = "profile.stale"
			case core.CodeRateLimitExceeded:
				key = "error.rate_limited"
			}
			renderFailure(appErr.StatusCode(), appErr, key)
			return
		}
		if !htmxresp.IsPartial(r) {
			successRedirect(w, r, "/profile")
			return
		}
		vm.ETag = user.ETag()
		vm.CSRF = d.csrf(w, r)
		setToast(w, r, i18n.T(ctx, "profile.avatar_deleted"))
		d.render(ctx, w, r, http.StatusOK, page.AvatarCardFragment(vm), nil)
	}
}

func logoutPostHandler(d Deps, all bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 无有效会话时幂等成功（网关已豁免 CSRF），只清 Cookie 并返回登录页。
		if _, appErr := parseForm(w, r, authFormMaxBytes); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		if p, ok := sessionActor(r); ok && d.Identity != nil {
			var appErr *core.Error
			if all {
				appErr = d.Identity.LogoutAll(r.Context(), p.ActorID)
			} else {
				appErr = d.Identity.Logout(r.Context(), p.PrincipalID)
			}
			if appErr != nil {
				httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
				return
			}
		}
		if d.Identity != nil {
			d.Identity.ApplyAuthCookiesCleared(w)
		} else {
			identity.ClearAuthCookies(w)
			w.Header().Set("Clear-Site-Data", identity.ClearSiteDataValue)
			w.Header().Set("Cache-Control", core.CacheControlNoStore)
		}
		successRedirect(w, r, "/login")
	}
}
