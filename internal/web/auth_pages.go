package web

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

// RegisterRoutes 注册认证与个人中心全部页面路由（RouteMeta 经注册表 Validate）。
func RegisterRoutes(reg *httpx.Registry, d Deps) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.HandlerFunc
	}{
		{LoginGetRouteMeta, loginGetHandler(d)},
		{LoginPostRouteMeta, loginPostHandler(d)},
		{LoginMFAPostRouteMeta, loginMFAPostHandler(d)},
		{RegisterGetRouteMeta, registerGetHandler(d)},
		{RegisterPostRouteMeta, registerPostHandler(d)},
		{ProfileGetRouteMeta, profileGetHandler(d)},
		{ProfilePostRouteMeta, profilePostHandler(d)},
		{PasswordPostRouteMeta, passwordPostHandler(d)},
		{AvatarUploadPostRouteMeta, avatarUploadPostHandler(d)},
		{AvatarDeletePostRouteMeta, avatarDeletePostHandler(d)},
		{LogoutPostRouteMeta, logoutPostHandler(d, false)},
		{LogoutAllPostRouteMeta, logoutPostHandler(d, true)},
		{TOTPGetRouteMeta, totpGetHandler(d)},
		{ProfileTOTPGetRouteMeta, profileTOTPRedirectHandler(d)},
		{TOTPSetupPostRouteMeta, totpSetupPostHandler(d)},
		{TOTPEnablePostRouteMeta, totpEnablePostHandler(d)},
		{TOTPDisablePostRouteMeta, totpDisablePostHandler(d)},
		{ProfileAPIKeysCreateRouteMeta, personalAPIKeysCreateHandler(d)},
		{ProfileAPIKeysRevokeRouteMeta, personalAPIKeysRevokeHandler(d)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return registerAdminUserRoutes(reg, d)
}

func loginGetHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p, ok := httpx.PrincipalFromContext(r.Context()); ok && p.Authenticated() && p.Method == httpx.AuthMethodSession {
			target := "/profile"
			if safe, err := core.ValidateReturnTo(r.URL.Query().Get("return_to")); err == nil && r.URL.Query().Has("return_to") {
				target = safe
			}
			successRedirect(w, r, target)
			return
		}
		ctx, locale := d.ctx(r)
		shell, ok := d.shell(w, r, locale, i18n.T(ctx, "login.title"))
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		vm := page.LoginView{
			CSRF:     shell.CSRF,
			ReturnTo: safeReturnToQuery(r),
			Notice:   noticeFromQuery(r, locale),
		}
		// 登录 MFA 分支通过 303/HX-Redirect 到整页 /login?mfa=1 展示第二步：
		// 整页重新渲染 <body hx-headers:inherited> 与隐藏 _csrf，避免轮换后的
		// 预认证 CSRF cookie 与页面继承头不一致（安全基线 §2.4）。
		if r.URL.Query().Get("mfa") == "1" {
			if c, err := r.Cookie(identity.PreAuthCookieName); err == nil && c.Value != "" {
				vm.MFA = true
				vm.ChallengeToken = c.Value
			}
		}
		if d.Identity != nil {
			if settings, appErr := d.Identity.SecuritySettings(r.Context()); appErr == nil {
				vm.RegistrationEnabled = settings.RegistrationEnabled
			}
			if hasUsers, err := d.Identity.HasUsers(r.Context()); err == nil {
				vm.HasUsers = hasUsers
			}
		} else {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		d.render(ctx, w, r, http.StatusOK, page.LoginFormFragment(vm), page.LoginPage(shell, vm))
	}
}

func loginPostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		labels := labelsFor(ctx, map[string]string{
			"email": "form.email", "password": "form.password",
		})
		vm := page.LoginView{ReturnTo: returnToFromForm(r)}
		renderFailure := func(status int, alert *primitive.AlertProps, fields []core.FieldError, formErrs []primitive.FieldErrorView) {
			vm.Alert = alert
			vm.InitialFieldErrors = formErrs
			shell, ok := d.shell(w, r, locale, i18n.T(ctx, "login.title"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			if d.Identity != nil {
				if settings, appErr := d.Identity.SecuritySettings(r.Context()); appErr == nil {
					vm.RegistrationEnabled = settings.RegistrationEnabled
				}
				if hasUsers, err := d.Identity.HasUsers(r.Context()); err == nil {
					vm.HasUsers = hasUsers
				}
			}
			vm.CSRF = shell.CSRF
			d.render(ctx, w, r, status, page.LoginFormFragment(vm), page.LoginPage(shell, vm))
		}
		values, appErr := parseForm(w, r, authFormMaxBytes, "email", "password", "return_to")
		if appErr != nil {
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.LoginFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(http.StatusUnprocessableEntity, nil, core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.LoginFormID))
			case core.CodePayloadTooLarge, core.CodeUnsupportedMediaType, core.CodeInvalidRequest:
				renderFailure(appErr.StatusCode(), d.errorAlert(ctx, "toast.error", appErr), nil, nil)
			default:
				httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			}
			return
		}
		vm.Email = scalar(values, "email")
		if d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		result, appErr := d.Identity.Login(r.Context(), vm.Email, scalar(values, "password"))
		if appErr != nil {
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.LoginFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(http.StatusUnprocessableEntity, nil, core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.LoginFormID))
			case core.CodeUnauthenticated:
				renderFailure(http.StatusUnauthorized, d.errorAlert(ctx, "login.invalid_credentials", appErr), nil, nil)
			case core.CodeRateLimitExceeded:
				renderFailure(http.StatusTooManyRequests, d.errorAlert(ctx, "error.rate_limited", appErr), nil, nil)
			default:
				renderFailure(appErr.StatusCode(), d.errorAlert(ctx, "toast.error", appErr), nil, nil)
			}
			return
		}
		if _, appErr := d.Identity.ApplyLoginResult(w, r, result); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		if result.MFARequired {
			successRedirect(w, r, mfaRedirectTarget(vm.ReturnTo))
			return
		}
		successRedirect(w, r, vm.ReturnTo)
	}
}

func loginMFAPostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		labels := labelsFor(ctx, map[string]string{
			"totp_code": "form.totp_code", "challenge_token": "form.totp_code",
		})
		vm := page.LoginView{ReturnTo: returnToFromForm(r), MFA: true}
		clearMFA := func() {
			if d.Identity != nil {
				d.Identity.ApplyMFAFailure(w)
			}
		}
		renderFailure := func(status int, alert *primitive.AlertProps, fields []core.FieldError, formErrs []primitive.FieldErrorView) {
			vm.Alert = alert
			vm.InitialFieldErrors = formErrs
			shell, ok := d.shell(w, r, locale, i18n.T(ctx, "login.title"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			vm.CSRF = shell.CSRF
			d.render(ctx, w, r, status, page.LoginFormFragment(vm), page.LoginPage(shell, vm))
		}
		values, appErr := parseForm(w, r, authFormMaxBytes, "challenge_token", "totp_code", "return_to")
		if appErr != nil {
			clearMFA()
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.LoginFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(http.StatusUnprocessableEntity, nil, core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.LoginFormID))
			case core.CodePayloadTooLarge, core.CodeUnsupportedMediaType, core.CodeInvalidRequest:
				renderFailure(appErr.StatusCode(), d.errorAlert(ctx, "toast.error", appErr), nil, nil)
			default:
				httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			}
			return
		}
		vm.ChallengeToken = scalar(values, "challenge_token")
		if d.Identity == nil {
			clearMFA()
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		if p, ok := httpx.PrincipalFromContext(r.Context()); ok && p.Authenticated() && p.Method == httpx.AuthMethodSession {
			clearMFA()
			renderFailure(http.StatusUnauthorized, d.errorAlert(ctx, "login.mfa_invalid", core.New(core.CodeUnauthenticated)), nil, nil)
			return
		}
		challengeToken, ok := d.Identity.ResolvePreAuthChallengeToken(r, vm.ChallengeToken)
		if !ok {
			clearMFA()
			renderFailure(http.StatusUnauthorized, d.errorAlert(ctx, "login.mfa_invalid", core.New(core.CodeUnauthenticated)), nil, nil)
			return
		}
		result, appErr := d.Identity.VerifyMFA(r.Context(), identity.VerifyMFAInput{
			ChallengeToken: challengeToken, TOTPCode: scalar(values, "totp_code"),
		})
		if appErr != nil {
			clearMFA()
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.LoginFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(http.StatusUnprocessableEntity, nil, core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.LoginFormID))
			case core.CodeUnauthenticated:
				renderFailure(http.StatusUnauthorized, d.errorAlert(ctx, "login.mfa_invalid", appErr), nil, nil)
			case core.CodeRateLimitExceeded:
				renderFailure(http.StatusTooManyRequests, d.errorAlert(ctx, "error.rate_limited", appErr), nil, nil)
			default:
				renderFailure(appErr.StatusCode(), d.errorAlert(ctx, "toast.error", appErr), nil, nil)
			}
			return
		}
		d.Identity.ApplyMFASuccess(w, r, result)
		successRedirect(w, r, vm.ReturnTo)
	}
}

func registerGetHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p, ok := httpx.PrincipalFromContext(r.Context()); ok && p.Authenticated() && p.Method == httpx.AuthMethodSession {
			// 已登录用户不展示注册表单，直接前往个人中心。
			successRedirect(w, r, "/profile")
			return
		}
		ctx, locale := d.ctx(r)
		shell, ok := d.shell(w, r, locale, i18n.T(ctx, "register.heading"))
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		vm := page.RegisterView{CSRF: shell.CSRF, Notice: noticeFromQuery(r, locale)}
		if d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		if settings, appErr := d.Identity.SecuritySettings(r.Context()); appErr == nil {
			vm.RegistrationEnabled = settings.RegistrationEnabled
		} else {
			httpx.WriteError(w, r, core.Wrap(core.CodeServiceUnavailable, appErr), httpx.RequestID(r.Context()))
			return
		}
		hasUsers, err := d.Identity.HasUsers(r.Context())
		if err != nil {
			httpx.WriteError(w, r, core.Wrap(core.CodeInternalError, err), httpx.RequestID(r.Context()))
			return
		}
		vm.FirstAdmin = !hasUsers
		status := http.StatusOK
		fragment := page.RegisterFormFragment(vm)
		if !vm.FirstAdmin && !vm.RegistrationEnabled {
			// 已有用户且关闭自助注册：不渲染可提交表单，仅展示关闭说明与登录入口。
			status = http.StatusForbidden
			fragment = page.RegisterDisabledFragment(vm)
		}
		d.render(ctx, w, r, status, fragment, page.RegisterPage(shell, vm))
	}
}

func registerPostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, locale := d.ctx(r)
		labels := labelsFor(ctx, map[string]string{
			"email": "form.email", "password": "form.password",
			"display_name": "form.display_name",
		})
		vm := page.RegisterView{}
		renderFailure := func(status int, alert *primitive.AlertProps, fields []core.FieldError, formErrs []primitive.FieldErrorView) {
			vm.Alert = alert
			vm.InitialFieldErrors = formErrs
			shell, ok := d.shell(w, r, locale, i18n.T(ctx, "register.heading"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			vm.CSRF = shell.CSRF
			if d.Identity != nil {
				if settings, appErr := d.Identity.SecuritySettings(r.Context()); appErr == nil {
					vm.RegistrationEnabled = settings.RegistrationEnabled
				}
				if hasUsers, err := d.Identity.HasUsers(r.Context()); err == nil {
					vm.FirstAdmin = !hasUsers
				}
			}
			fragment := page.RegisterFormFragment(vm)
			if !vm.FirstAdmin && !vm.RegistrationEnabled {
				status = http.StatusForbidden
				fragment = page.RegisterDisabledFragment(vm)
			}
			d.render(ctx, w, r, status, fragment, page.RegisterPage(shell, vm))
		}
		values, appErr := parseForm(w, r, authFormMaxBytes, "email", "password", "display_name")
		if appErr != nil {
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.RegisterFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(http.StatusUnprocessableEntity, nil, core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.RegisterFormID))
			case core.CodePayloadTooLarge, core.CodeUnsupportedMediaType, core.CodeInvalidRequest:
				renderFailure(appErr.StatusCode(), d.errorAlert(ctx, "toast.error", appErr), nil, nil)
			default:
				httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			}
			return
		}
		vm.Email = scalar(values, "email")
		vm.DisplayName = scalar(values, "display_name")
		if d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		_, appErr = d.Identity.Register(r.Context(), identity.RegisterInput{
			Email: vm.Email, Password: scalar(values, "password"), DisplayName: vm.DisplayName,
		})
		if appErr != nil {
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.RegisterFormID, core.ErrorFields(appErr), labels)
					return
				}
				renderFailure(http.StatusUnprocessableEntity, nil, core.ErrorFields(appErr), d.validationFields(ctx, core.ErrorFields(appErr), labels, page.RegisterFormID))
			case core.CodeFeatureDisabled:
				renderFailure(http.StatusForbidden, d.errorAlert(ctx, "register.disabled_error", appErr), nil, nil)
			case core.CodeConflict:
				renderFailure(http.StatusConflict, d.errorAlert(ctx, "register.conflict", appErr), nil, nil)
			case core.CodeRateLimitExceeded:
				renderFailure(http.StatusTooManyRequests, d.errorAlert(ctx, "error.rate_limited", appErr), nil, nil)
			default:
				renderFailure(appErr.StatusCode(), d.errorAlert(ctx, "toast.error", appErr), nil, nil)
			}
			return
		}
		successRedirect(w, r, "/login?notice=registered")
	}
}

func safeReturnToQuery(r *http.Request) string {
	if safe, err := core.ValidateReturnTo(r.URL.Query().Get("return_to")); err == nil {
		return safe
	}
	return "/"
}

// mfaRedirectTarget 构造经本服务校验的同源 MFA 步骤跳转目标。
// return_to 已由 returnToFromForm 通过 core.ValidateReturnTo 校验，故仅把
// QueryEscape 产生的 %2F 还原为 '/'（不引入新的百分号编码分隔符），
// 使最终目标同时通过 htmxresp.WriteSuccessRedirect 的同源校验。
func mfaRedirectTarget(returnTo string) string {
	safe, err := core.ValidateReturnTo(returnTo)
	if err != nil || safe == "" || safe == "/" {
		return "/login?mfa=1"
	}
	return "/login?mfa=1&return_to=" + strings.ReplaceAll(url.QueryEscape(safe), "%2F", "/")
}
