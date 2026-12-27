package web

import (
	"net/http"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

func (d Deps) currentTOTPView(w http.ResponseWriter, r *http.Request, locale string) (page.TOTPView, bool) {
	if d.Identity == nil {
		return page.TOTPView{}, false
	}
	shell, ok := d.shell(w, r, locale, i18n.TFor(locale, "totp.title"))
	if !ok {
		return page.TOTPView{}, false
	}
	vm := page.TOTPView{CSRF: shell.CSRF, Notice: noticeFromQuery(r, locale)}
	if sec, appErr := d.Identity.SecuritySettings(r.Context()); appErr == nil {
		vm.FeatureEnabled = sec.OTPEnabled
	}
	if status, appErr := d.Identity.TOTPStatus(r.Context(), sessionActorID(r)); appErr == nil {
		vm.Enabled, vm.Configured = status.Enabled, status.Configured
	}
	return vm, true
}

// profileTOTPRedirectHandler 兼容矩阵 AUTH-02 的 /profile/totp 路径，重定向到规范 /totp。
func profileTOTPRedirectHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := sessionActor(r); !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		successRedirect(w, r, "/totp")
	}
}

func totpGetHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := sessionActor(r); !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		vm, ok := d.currentTOTPView(w, r, locale)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		status := http.StatusOK
		if !vm.FeatureEnabled {
			vm.Alert = d.errorAlert(ctx, "totp.feature_disabled", core.New(core.CodeFeatureDisabled))
			status = http.StatusForbidden
		}
		shell, ok := d.shell(w, r, locale, i18n.T(ctx, "totp.title"))
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		vm.CSRF = shell.CSRF
		d.render(ctx, w, r, status, page.TOTPPanelFragment(vm), page.TOTPPage(shell, vm))
	}
}

func totpSetupPostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		if _, ok := sessionActor(r); !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		renderFailure := func(appErr *core.Error, key string) {
			vm, ok := d.currentTOTPView(w, r, locale)
			if !ok {
				httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
				return
			}
			if appErr.Code == core.CodeFeatureDisabled {
				vm.FeatureEnabled = false
				key = "totp.feature_disabled"
			}
			vm.Alert = d.errorAlert(ctx, key, appErr)
			shell, ok := d.shell(w, r, locale, i18n.T(ctx, "totp.title"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			vm.CSRF = shell.CSRF
			d.render(ctx, w, r, appErr.StatusCode(), page.TOTPPanelFragment(vm), page.TOTPPage(shell, vm))
		}
		if _, appErr := parseForm(w, r, authFormMaxBytes); appErr != nil {
			renderFailure(appErr, "toast.error")
			return
		}
		result, appErr := d.Identity.SetupTOTP(r.Context(), sessionActorID(r))
		if appErr != nil {
			key := "toast.error"
			switch appErr.Code {
			case core.CodeFeatureDisabled:
				key = "totp.feature_disabled"
			case core.CodeConflict:
				key = "totp.already_enabled"
			}
			renderFailure(appErr, key)
			return
		}
		vm, ok := d.currentTOTPView(w, r, locale)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		// Secret / otpauth URI / QR 仅出现在此次响应；响应由 htmxresp.Render 设置 no-store。
		vm.Setup = &page.TOTPSetupView{
			Secret: result.Secret, OTPAuthURI: result.OTPAuthURI,
		}
		shell, ok := d.shell(w, r, locale, i18n.T(ctx, "totp.title"))
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		vm.CSRF = shell.CSRF
		d.render(ctx, w, r, http.StatusOK, page.TOTPPanelFragment(vm), page.TOTPPage(shell, vm))
	}
}

func totpEnablePostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		p, ok := sessionActor(r)
		if !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		labels := labelsFor(ctx, map[string]string{"totp_code": "form.totp_code"})
		vm, ok := d.currentTOTPView(w, r, locale)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		renderFailure := func(appErr *core.Error, key string, fields []core.FieldError, formErrs []primitive.FieldErrorView) {
			vm.Alert = d.errorAlert(ctx, key, appErr)
			vm.InitialErrors = formErrs
			shell, ok := d.shell(w, r, locale, i18n.T(ctx, "totp.title"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			vm.CSRF = shell.CSRF
			d.render(ctx, w, r, appErr.StatusCode(), page.TOTPEnableFormFragment(vm), page.TOTPPage(shell, vm))
		}
		values, appErr := parseForm(w, r, authFormMaxBytes, "totp_code")
		if appErr != nil {
			if appErr.Code == core.CodeValidationError {
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.TOTPEnableFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(appErr, "validation.generic", core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.TOTPEnableFormID))
				return
			}
			renderFailure(appErr, "toast.error", nil, nil)
			return
		}
		result, appErr := d.Identity.EnableTOTP(r.Context(), p.ActorID, p.PrincipalID, scalar(values, "totp_code"))
		if appErr != nil {
			key := "totp.enable_invalid"
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.TOTPEnableFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(appErr, "validation.generic", core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.TOTPEnableFormID))
				return
			case core.CodeFeatureDisabled:
				key = "totp.feature_disabled"
			case core.CodeConflict:
				key = "totp.already_enabled"
			case core.CodeNotFound:
				key = "totp.not_enabled_error"
			case core.CodeRateLimitExceeded:
				key = "error.rate_limited"
			}
			renderFailure(appErr, key, nil, nil)
			return
		}
		// 启用 TOTP 递增代际并轮换当前会话与 CSRF（与 API 共用 Cookie 语义）。
		d.Identity.ApplySessionRotation(w, r, result.Session)
		successRedirect(w, r, "/totp?notice=totp_enabled")
	}
}

func totpDisablePostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		p, ok := sessionActor(r)
		if !ok || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		labels := labelsFor(ctx, map[string]string{
			"current_password": "form.current_password", "totp_code": "form.totp_code",
		})
		vm, ok := d.currentTOTPView(w, r, locale)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		renderFailure := func(appErr *core.Error, key string, fields []core.FieldError, formErrs []primitive.FieldErrorView) {
			vm.Alert = d.errorAlert(ctx, key, appErr)
			vm.InitialErrors = formErrs
			shell, ok := d.shell(w, r, locale, i18n.T(ctx, "totp.title"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			vm.CSRF = shell.CSRF
			d.render(ctx, w, r, appErr.StatusCode(), page.TOTPDisableFormFragment(vm), page.TOTPPage(shell, vm))
		}
		values, appErr := parseForm(w, r, authFormMaxBytes, "current_password", "totp_code")
		if appErr != nil {
			if appErr.Code == core.CodeValidationError {
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.TOTPDisableFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(appErr, "validation.generic", core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.TOTPDisableFormID))
				return
			}
			renderFailure(appErr, "toast.error", nil, nil)
			return
		}
		result, appErr := d.Identity.DisableTOTP(r.Context(), p.ActorID, p.PrincipalID,
			scalar(values, "current_password"), scalar(values, "totp_code"))
		if appErr != nil {
			key := "totp.disable_invalid"
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.TOTPDisableFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(appErr, "validation.generic", core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.TOTPDisableFormID))
				return
			case core.CodeFeatureDisabled:
				key = "totp.feature_disabled"
			case core.CodeConflict:
				key = "totp.not_enabled_error"
			case core.CodeRateLimitExceeded:
				key = "error.rate_limited"
			}
			renderFailure(appErr, key, nil, nil)
			return
		}
		d.Identity.ApplySessionRotation(w, r, result.Session)
		successRedirect(w, r, "/totp?notice=totp_disabled")
	}
}
