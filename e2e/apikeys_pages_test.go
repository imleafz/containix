package e2e

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/ui"
	"github.com/imleafz/containix/internal/ui/page"
)

type apiKeyE2ESession struct {
	userID string
	token  string
	csrf   string
}

type apiKeyE2EEnv struct {
	URL      string
	Client   *http.Client
	Identity *identity.Service
	Store    *store.Store
	Manager  apiKeyE2ESession
	Viewer   apiKeyE2ESession
	TeamID   string
}

func newAPIKeyE2EEnv(t *testing.T) *apiKeyE2EEnv {
	t.Helper()
	requireE2E(t)
	requireUIAssets(t)
	st := testdb.SQLite(t).Open(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.Exec(ctx, q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}
	settingsSvc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, appErr := settingsSvc.Update(ctx, settings.UpdateInput{
		ExpectedVersion: 1, Patch: settings.Patch{RegistrationEnabled: &yes}, ActorID: "seed",
	}); appErr != nil {
		t.Fatal(appErr)
	}
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: authzE2EUUID(180)})
	if err != nil {
		t.Fatal(err)
	}
	sink := &audit.Sink{Writer: writer}
	engine, err := authzengine.NewEngine(st, authzengine.WithAuditSink(sink),
		authzengine.WithAPIKeyProvider(authzengine.NewStoreAPIKeyProvider(st)))
	if err != nil {
		t.Fatal(err)
	}
	identitySvc, err := identity.New(st, suite,
		identity.WithSecuritySettingsProvider(settingsSvc),
		identity.WithAuditWriter(writer),
		identity.WithAPIKeyTeamAuthorizer(engine))
	if err != nil {
		t.Fatal(err)
	}
	adminSvc, err := authzadmin.New(st, engine,
		authzadmin.WithAuditWriter(writer),
		authzadmin.WithTeamAPIKeyRevoker(identitySvc))
	if err != nil {
		t.Fatal(err)
	}
	login := func(email string) apiKeyE2ESession {
		result, appErr := identitySvc.Login(ctx, email, e2ePassword)
		if appErr != nil || result.Session == nil {
			t.Fatalf("login %s: %v", email, appErr)
		}
		return apiKeyE2ESession{userID: result.User.ID, token: result.Session.Token, csrf: identity.SessionCSRFToken(result.Session.Token)}
	}
	managerReg, appErr := identitySvc.Register(ctx, identity.RegisterInput{
		Email: "manager@example.com", Password: e2ePassword, DisplayName: "Manager",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	viewerReg, appErr := identitySvc.Register(ctx, identity.RegisterInput{
		Email: "viewer@example.com", Password: e2ePassword, DisplayName: "Viewer",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	teamID := authzE2EUUID(181)
	roleOwner := authzE2EUUID(182)
	roleViewer := authzE2EUUID(183)
	permsOwner, err := authz.ExpandTemplate(authz.TemplateTeamOwner)
	if err != nil {
		t.Fatal(err)
	}
	now, err := st.CurrentMillis(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, 'Key Team', '', ?, ?)`, teamID, now, now)
	exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		VALUES (?, ?, ?, 'Team Owner', '', 1, ?, ?)`, roleOwner, teamID, string(authz.TemplateTeamOwner), now, now)
	for _, perm := range permsOwner {
		exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)`, roleOwner, perm)
	}
	// 只读团队成员：具备 team:read 可查看团队详情，但无 membership:manage。
	exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		VALUES (?, ?, '', 'Team Read Only', '', 0, ?, ?)`, roleViewer, teamID, now, now)
	exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, 'team:read')`, roleViewer)
	exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`, managerReg.User.ID, roleOwner, now)
	exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`, viewerReg.User.ID, roleViewer, now)
	exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		VALUES (?, ?, 'owner', 'manual', NULL, ?, ?)`, teamID, managerReg.User.ID, now, now)
	exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		VALUES (?, ?, 'member', 'manual', NULL, ?, ?)`, teamID, viewerReg.User.ID, now, now)

	assets, err := ui.ManifestAssets()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Role: config.RoleAll}
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithDB(st), server.WithIdentity(identitySvc), server.WithSettingsService(settingsSvc),
		server.WithAuthorizer(engine), server.WithAuditSink(sink),
		server.WithAuthzAdminService(adminSvc), server.WithAssets(assets))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	client := *srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &apiKeyE2EEnv{
		URL: srv.URL, Client: &client, Identity: identitySvc, Store: st,
		Manager: login("manager@example.com"), Viewer: login("viewer@example.com"), TeamID: teamID,
	}
}

func (e *apiKeyE2EEnv) setCookies(b *Browser, s apiKeyE2ESession) {
	b.Do(chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		params := []*network.CookieParam{
			{Name: identity.SessionCookieName, Value: s.token, URL: e.URL, Path: "/", Secure: true, HTTPOnly: true, SameSite: network.CookieSameSiteLax},
			{Name: identity.CSRFCookieName, Value: s.csrf, URL: e.URL, Path: "/", Secure: true, SameSite: network.CookieSameSiteLax},
			{Name: "__Host-containix_locale", Value: "en", URL: e.URL, Path: "/", Secure: true, HTTPOnly: true, SameSite: network.CookieSameSiteLax},
		}
		_, err := cdp.Call(ctx, target, network.SetCookies, network.SetCookiesParams{Cookies: params})
		return err
	}))
}

func (e *apiKeyE2EEnv) postForm(t *testing.T, s apiKeyE2ESession, target string, form url.Values, htmx bool) *http.Response {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("_csrf", s.csrf)
	req, err := http.NewRequest(http.MethodPost, e.URL+target, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: s.token})
	req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: s.csrf})
	if htmx {
		req.Header.Set("HX-Request", "true")
		req.Header.Set("HX-Request-Type", "partial")
	}
	resp, err := e.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// reloadAPIKeysPage 强制整页刷新（相同 URL 的 chromedp.Navigate 不会重载文档）。
func reloadAPIKeysPage(b *Browser) {
	b.WaitForPageReload(func() {
		b.EvalBool(`(() => { location.reload(); return true; })()`)
	})
}

// detachHTMXFromForm 克隆表单并移除全部 htmx 属性，模拟无 JS 原生表单 POST（303 PRG）。
func detachHTMXFromForm(b *Browser, formID string) {
	if !b.EvalBool(`(() => {
		const f = document.getElementById('` + formID + `');
		if (!f) return false;
		const clone = f.cloneNode(true);
		for (const a of Array.from(clone.attributes)) {
			if (a.name.startsWith('hx-') || a.name.startsWith('data-htmx')) clone.removeAttribute(a.name);
		}
		f.replaceWith(clone);
		return true;
	})()`) {
		b.T.Fatalf("failed to detach htmx from #%s", formID)
	}
}

func TestAPIKeyPersonalAndTeamBrowserFlow(t *testing.T) {
	env := newAPIKeyE2EEnv(t)
	b := NewBrowser(t)
	env.setCookies(b, env.Manager)

	// 个人中心 API Key 入口：继承 CSRF 头、no-store、422 无障碍。
	b.Navigate(env.URL + "/profile#api-keys")
	b.WaitVisible("#personal-api-key-form")
	if !strings.Contains(b.EvalString(`document.body.getAttribute('hx-headers:inherited') || ''`), "X-CSRF-Token") {
		t.Fatal("missing inherited CSRF header")
	}
	ccReq, err := http.NewRequest(http.MethodGet, env.URL+"/profile", nil)
	if err != nil {
		t.Fatal(err)
	}
	ccReq.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: env.Manager.token})
	ccReq.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: env.Manager.csrf})
	ccReq.Header.Set("HX-Request", "true")
	ccReq.Header.Set("HX-Request-Type", "partial")
	ccResp, err := env.Client.Do(ccReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = ccResp.Body.Close()
	if ccResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("profile cache-control = %q, want no-store", ccResp.Header.Get("Cache-Control"))
	}
	b.SetValue("#personal-api-key-form-name", "Invalid Expiry Key")
	b.SetValue("#personal-api-key-form-expires_at", "2020-01-01T00:00")
	b.Click(`#personal-api-key-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#personal-api-key-form-errors [data-field="expires_at"]') !== null`)
	if b.EvalString(`document.querySelector('#personal-api-key-form-expires_at').getAttribute('aria-invalid') || ''`) != "true" ||
		b.EvalString(`document.activeElement?.id || ''`) != "personal-api-key-form-errors" {
		t.Fatal("personal 422 a11y state wrong")
	}

	// 成功创建个人密钥：一次性明文 + 复制按钮。
	b.SetValue("#personal-api-key-form-name", "Browser Personal Key")
	b.SetValue("#personal-api-key-form-expires_at", time.Now().UTC().Add(30*24*time.Hour).Format(page.APIKeyDateTimeLocalFmt))
	b.Click(`#personal-api-key-form-perm-containerlist`)
	b.Click(`#personal-api-key-form button[type=submit]`)
	b.WaitPredicate(`!!document.querySelector('#apikey-created [data-token-value]')`)
	personalToken := b.EvalString(`document.querySelector('#apikey-created [data-token-value]').textContent.trim()`)
	if !strings.HasPrefix(personalToken, "cnx_") || len(personalToken) != 47 {
		t.Fatalf("personal token = %q", personalToken)
	}
	b.Click(`[data-copy-token]`)
	b.WaitPredicate(`document.querySelector('[data-copy-status]')?.textContent.length > 0`)
	if !strings.Contains(b.Text("#apikey-created"), "shown only once") {
		t.Fatal("one-time notice missing")
	}
	// 隐藏令牌按钮从 DOM 移除明文。
	b.Click(`[data-dismiss-token]`)
	b.WaitPredicate(`document.querySelectorAll('[data-token-panel]').length === 0`)

	// 刷新/再次进入后不显示明文，仅显示掩码与元数据。
	reloadAPIKeysPage(b)
	b.WaitPredicate(`document.querySelector('#personal-api-key-list tbody')?.textContent.includes('Browser Personal Key') === true`)
	if strings.Contains(b.EvalString(`document.body.textContent`), personalToken) ||
		b.EvalInt(`document.querySelectorAll('#apikey-created').length`) != 0 {
		t.Fatal("personal token persisted after reload")
	}
	listText := b.Text("#personal-api-key-list")
	for _, want := range []string{personalToken[:12] + "…", "container:list", "Active", "UTC"} {
		if !strings.Contains(listText, want) {
			t.Fatalf("personal list missing %q: %s", want, listText)
		}
	}
	if strings.Contains(listText, "token_hash") {
		t.Fatal("token hash displayed")
	}

	// 过期时间 422（过去时间）。
	b.SetValue("#personal-api-key-form-name", "Past Key")
	b.SetValue("#personal-api-key-form-expires_at", "2020-01-01T00:00")
	b.Click(`#personal-api-key-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#personal-api-key-form-errors [data-field="expires_at"]') !== null`)

	// 通过原生 <dialog> 吊销个人密钥，列表状态立即变为 Revoked。
	reloadAPIKeysPage(b)
	b.WaitPredicate(`!!document.querySelector('button[data-dialog-open^="apikeys-revoke-"]')`)
	dialogID := b.EvalString(`document.querySelector('button[data-dialog-open^="apikeys-revoke-"]').dataset.dialogOpen`)
	b.Click(`button[data-dialog-open="` + dialogID + `"]`)
	b.WaitPredicate(`document.getElementById("` + dialogID + `")?.open === true`)
	b.Click(`#` + dialogID + `-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#personal-api-key-list tbody')?.textContent.includes('Revoked') === true`)
	if strings.Contains(b.EvalString(`document.body.textContent`), personalToken) {
		t.Fatal("personal token leaked after revoke")
	}

	// 混合状态（活跃 + 已吊销）表格列数一致，吊销时间用 <time datetime> 输出。
	b.SetValue("#personal-api-key-form-name", "Second Active Key")
	b.SetValue("#personal-api-key-form-expires_at", time.Now().UTC().Add(30*24*time.Hour).Format(page.APIKeyDateTimeLocalFmt))
	b.Click(`#personal-api-key-form-perm-containerlist`)
	b.Click(`#personal-api-key-form button[type=submit]`)
	b.WaitPredicate(`!!document.querySelector('#apikey-created [data-token-value]')`)
	reloadAPIKeysPage(b)
	b.WaitPredicate(`document.querySelectorAll('#personal-api-key-list tbody tr').length === 2`)
	if !b.EvalBool(`(() => {
		const t = document.querySelector('#personal-api-key-list table');
		const cols = t.querySelectorAll('thead th').length;
		const rows = Array.from(t.querySelectorAll('tbody tr'));
		return rows.length === 2 && rows.every((r) => r.querySelectorAll('td').length === cols) &&
			!!t.querySelector('tbody time[datetime]');
	})()`) {
		t.Fatal("mixed-state personal table columns or revoked <time> wrong")
	}

	// 无 JS 表单提交（移除 hx-post）→ 303 PRG → 跟随 GET 一次性展示令牌 → 刷新不残留且不重复创建。
	detachHTMXFromForm(b, "personal-api-key-form")
	b.SetValue("#personal-api-key-form-name", "NoJS PRG Key")
	b.SetValue("#personal-api-key-form-expires_at", time.Now().UTC().Add(30*24*time.Hour).Format(page.APIKeyDateTimeLocalFmt))
	b.Click(`#personal-api-key-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#apikey-created')?.textContent.includes('API Key token (shown once)') === true`)
	prgToken := b.EvalString(`document.querySelector('#apikey-created [data-token-value]').textContent.trim()`)
	if !strings.HasPrefix(prgToken, "cnx_") || len(prgToken) != 47 ||
		!strings.Contains(b.EvalString(`location.pathname + location.hash`), "/profile#api-keys") {
		t.Fatalf("no-JS PRG token/settlement wrong: %q", prgToken)
	}
	reloadAPIKeysPage(b)
	b.WaitPredicate(`document.querySelector('#personal-api-key-list tbody')?.textContent.includes('NoJS PRG Key') === true`)
	if strings.Contains(b.EvalString(`document.body.textContent`), prgToken) ||
		b.EvalInt(`Array.from(document.querySelectorAll('#personal-api-key-list tbody tr')).filter((r) => r.textContent.includes('NoJS PRG Key')).length`) != 1 {
		t.Fatal("no-JS PRG reload leaked token or duplicated key")
	}

	// 团队 manager：权限上限禁用项与成功创建受限团队密钥。
	detailURL := env.URL + page.TeamsAction(env.TeamID)
	b.Navigate(detailURL)
	b.WaitVisible("#team-api-key-form")
	hint := b.Text("#team-api-key-form-permissions-help")
	if !strings.Contains(hint, "Wildcard") || !strings.Contains(hint, "config:share") {
		t.Fatalf("team permission ceiling hint missing: %q", hint)
	}
	for _, disabled := range []string{"configshare", "secretshare", "environmentmanage", "userlist"} {
		sel := `#team-api-key-form-perm-` + disabled
		if !b.EvalBool(`document.querySelector('` + sel + `')?.disabled === true`) {
			t.Fatalf("team action %s not disabled", disabled)
		}
	}
	if b.EvalBool(`document.querySelector('#team-api-key-form-perm-containerlist')?.disabled === true`) {
		t.Fatal("grantable team action disabled")
	}
	// permissions 缺失 422：错误汇总锚点存在且 fieldset/复选框具备 aria-invalid/describedby。
	b.SetValue("#team-api-key-form-name", "No Perms Team Key")
	b.Click(`#team-api-key-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#team-api-key-form-errors [data-field="permissions"]') !== null`)
	if !b.EvalBool(`(() => {
		const fs = document.getElementById('team-api-key-form-permissions');
		const cb = document.querySelector('#team-api-key-form input[name="permissions"]');
		return !!fs && fs.getAttribute('aria-invalid') === 'true' &&
			cb.getAttribute('aria-invalid') === 'true' &&
			(fs.getAttribute('aria-describedby') || '').includes('team-api-key-form-errors') &&
			(cb.getAttribute('aria-describedby') || '').includes('team-api-key-form-errors') &&
			document.activeElement?.id === 'team-api-key-form-errors';
	})()`) {
		t.Fatal("permissions 422 anchor or a11y association wrong")
	}
	b.SetValue("#team-api-key-form-name", "Browser Team Key")
	b.Click(`#team-api-key-form-perm-containerlist`)
	b.Click(`#team-api-key-form button[type=submit]`)
	b.WaitPredicate(`!!document.querySelector('#apikey-created [data-token-value]')`)
	teamToken := b.EvalString(`document.querySelector('#apikey-created [data-token-value]').textContent.trim()`)
	if !strings.HasPrefix(teamToken, "cnx_") || len(teamToken) != 47 {
		t.Fatalf("team token = %q", teamToken)
	}
	reloadAPIKeysPage(b)
	b.WaitPredicate(`document.querySelector('#team-api-key-list tbody')?.textContent.includes('Browser Team Key') === true`)
	if strings.Contains(b.EvalString(`document.body.textContent`), teamToken) {
		t.Fatal("team token persisted after reload")
	}
	// 团队无 JS PRG：303 → 跟随 GET 一次性展示令牌 → 刷新无残留且不重复创建。
	detachHTMXFromForm(b, "team-api-key-form")
	b.SetValue("#team-api-key-form-name", "NoJS Team PRG Key")
	b.Click(`#team-api-key-form-perm-containerlist`)
	b.Click(`#team-api-key-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#apikey-created')?.textContent.includes('API Key token (shown once)') === true`)
	teamPRGToken := b.EvalString(`document.querySelector('#apikey-created [data-token-value]').textContent.trim()`)
	if !strings.HasPrefix(teamPRGToken, "cnx_") || len(teamPRGToken) != 47 ||
		!strings.HasPrefix(b.EvalString(`location.pathname + location.hash`), page.TeamsAction(env.TeamID)+"#team-apikeys") {
		t.Fatalf("team no-JS PRG token/settlement wrong: %q", teamPRGToken)
	}
	reloadAPIKeysPage(b)
	b.WaitPredicate(`document.querySelectorAll('#team-api-key-list tbody tr').length === 2`)
	if strings.Contains(b.EvalString(`document.body.textContent`), teamPRGToken) ||
		b.EvalInt(`Array.from(document.querySelectorAll('#team-api-key-list tbody tr')).filter((r) => r.textContent.includes('NoJS Team PRG Key')).length`) != 1 {
		t.Fatal("team no-JS PRG reload leaked token or duplicated key")
	}
	teamDialog := b.EvalString(`document.querySelector('button[data-dialog-open^="apikeys-revoke-"]')?.dataset.dialogOpen || ''`)
	if teamDialog == "" {
		t.Fatal("team revoke dialog missing")
	}
	b.Click(`button[data-dialog-open="` + teamDialog + `"]`)
	b.WaitPredicate(`document.getElementById("` + teamDialog + `")?.open === true`)
	b.Click(`#` + teamDialog + `-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#team-api-key-list tbody')?.textContent.includes('Revoked') === true`)
	if !b.EvalBool(`(() => {
		const t = document.querySelector('#team-api-key-list table');
		const cols = t.querySelectorAll('thead th').length;
		const rows = Array.from(t.querySelectorAll('tbody tr'));
		return rows.length === 2 && rows.every((r) => r.querySelectorAll('td').length === cols) &&
			!!t.querySelector('tbody time[datetime]');
	})()`) {
		t.Fatal("mixed-state team table columns or revoked <time> wrong")
	}

	// 直接探针：团队权限上限 422、403 非 manager、API Key Bearer 访问管理页 401。
	resp := env.postForm(t, env.Manager, page.TeamsAction(env.TeamID)+"/api-keys", url.Values{
		"name": {"Escalate"}, "team_id": {env.TeamID}, "permissions": {"environment:manage"},
	}, true)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("team escalation = %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	resp = env.postForm(t, env.Viewer, page.TeamsAction(env.TeamID)+"/api-keys", url.Values{
		"name": {"Denied"}, "team_id": {env.TeamID}, "permissions": {"container:list"},
	}, true)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer create = %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	bearerReq, err := http.NewRequest(http.MethodGet, env.URL+"/profile", nil)
	if err != nil {
		t.Fatal(err)
	}
	bearerReq.Header.Set("Authorization", "Bearer "+teamToken)
	bearerReq.Header.Set("HX-Request", "true")
	bearerReq.Header.Set("HX-Request-Type", "partial")
	bearerResp, err := env.Client.Do(bearerReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = bearerResp.Body.Close()
	if bearerResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Bearer on /profile = %d, want 401", bearerResp.StatusCode)
	}

	// 非 manager 浏览器视图：不显示团队管理入口/按钮，但个人中心入口仍可用。
	env.setCookies(b, env.Viewer)
	reloadAPIKeysPage(b)
	b.WaitPredicate(`document.body.textContent.includes('Key Team')`)
	if b.EvalInt(`document.querySelectorAll('#team-api-key-form, #team-apikeys').length`) != 0 {
		t.Fatal("viewer sees team API key management")
	}
	b.Navigate(env.URL + "/profile#api-keys")
	b.WaitVisible("#personal-api-key-form")

	b.Screenshot("apikeys-pages")
	b.AssertNoProblems()
}
