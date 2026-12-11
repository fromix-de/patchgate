package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/backup"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/dnsptr"
	"github.com/fromix-de/patchgate/internal/entitlement"
	"github.com/fromix-de/patchgate/internal/events"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/ingest"
	"github.com/fromix-de/patchgate/internal/module"
	"github.com/fromix-de/patchgate/internal/notify"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

const testPassword = "correct horse battery"

type nopController struct{}

func (nopController) Parse(context.Context) error       { return nil }
func (nopController) Reconfigure(context.Context) error { return nil }

type testEnv struct {
	handler http.Handler
	server  *Server
	store   *store.Store
	csrf    *CSRF
	layout  squidconf.Layout
	live    *settings.Live
	admin   store.User
	viewer  store.User
	entryID int64
	// certCalls records the helper actions; certAnswer is the JSON answer.
	certCalls  []string
	certAnswer string
	// restarts counts Squid restarts.
	restarts int
	certs    *tlscert.Client
	// listener records moves of the web interface.
	listener *fakeListener
	webCerts *tlscert.WebStore
	backups  *backup.Service
	// mails records the e-mails sent; mailErr makes delivery fail.
	mails    []sentMail
	mailErr  error
	notifier *notify.Service
}

// sentMail is an e-mail handed to the test mailer.
type sentMail struct {
	From    string
	To      []string
	Message notify.Message
}

// testMailer records e-mails in the test environment.
type testMailer struct{ env *testEnv }

func (m testMailer) Send(_ context.Context, from string, to []string, message notify.Message, _ time.Time) error {
	if m.env.mailErr != nil {
		return m.env.mailErr
	}
	m.env.mails = append(m.env.mails, sentMail{From: from, To: to, Message: message})
	return nil
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWith(t, nil)
}

// newTestEnvWith lets a test change the configuration before the server is
// built.
func newTestEnvWith(t *testing.T, adjust func(*config.Config)) *testEnv {
	t.Helper()
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	root := filepath.ToSlash(t.TempDir())
	for _, dir := range []string{"conf.d", "whitelists"} {
		if err := os.Mkdir(filepath.FromSlash(path.Join(root, dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Defaults()
	cfg.Auth.BcryptCost = 10
	cfg.Auth.FailureDelay = 0
	cfg.UI.DefaultLanguage = "en"
	cfg.UI.Timezone = "UTC"
	cfg.SettingsFile = path.Join(root, "settings.yaml")
	cfg.Path = path.Join(root, "config.yaml")
	if adjust != nil {
		adjust(&cfg)
	}
	if err := os.WriteFile(filepath.FromSlash(cfg.Path), []byte("# test configuration\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	env := &testEnv{store: db, layout: squidconf.Layout{
		ConfFile: path.Join(root, "conf.d", "patchgate.conf"), WhitelistDir: path.Join(root, "whitelists"),
	}}
	env.admin = createUser(t, db, "admin", store.RoleAdmin, cfg.Auth.BcryptCost)
	env.viewer = createUser(t, db, "viewer", store.RoleViewer, cfg.Auth.BcryptCost)
	env.entryID, err = db.Q().InsertLogEntry(ctx, store.LogEntry{
		Time: time.Now(), ClientIP: "10.0.0.5", ResultCode: "TCP_DENIED", HTTPStatus: 403,
		Method: "CONNECT", URL: "deb.debian.org:443", Host: "deb.debian.org", MIME: "-", Denied: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	catalog, err := i18n.Load("", "en")
	if err != nil {
		t.Fatal(err)
	}
	if env.csrf, err = NewCSRF(); err != nil {
		t.Fatal(err)
	}
	auth, err := NewAuthenticator(db, time.Minute, 0, 2, cfg.Auth.BcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	modules, err := module.Load(nil, module.Env{Logger: logger, Store: db, Entitlements: entitlement.Unlimited{}})
	if err != nil {
		t.Fatal(err)
	}
	if env.live, _, err = settings.Load(cfg); err != nil {
		t.Fatal(err)
	}
	env.certAnswer = `{"status":{"modes":{"manual":{"cert_file":"/etc/squid/ssl/proxy-ca.pem","found":false}},"checked_at":"2026-01-01T00:00:00Z"}}`
	env.certs = tlscert.NewClientWithRunner("/etc/patchgate/config.yaml", func(_ context.Context, args []string, _ []byte) ([]byte, error) {
		env.certCalls = append(env.certCalls, args[len(args)-1])
		return []byte(env.certAnswer), nil
	})
	gate := tlscert.NewGate(env.certs, func() tlscert.Switch {
		values := env.live.Values()
		return tlscert.Switch{Enabled: values.TLS.Enabled, Mode: values.TLS.Mode, Listen: values.Proxy.Listen}
	})
	options := func() squidconf.Options { return squidconf.NewOptions(env.live.Config(), gate.Active()) }
	restart := func(context.Context, bool) error {
		env.restarts++
		return nil
	}
	applier := policy.NewApplier(db, squidconf.NewWriter(env.layout, nopController{}), env.layout,
		options, modules.SquidDirectives, restart, logger)
	renderer, err := NewRenderer(RendererSettings{Live: env.live, TLSActive: gate.Active, Version: "1.2.3"},
		catalog, env.csrf, applier.Status, logger)
	if err != nil {
		t.Fatal(err)
	}
	env.listener = &fakeListener{}
	certDir := t.TempDir()
	webCert, _, err := tlscert.WebCertificate(filepath.Join(certDir, "webui.crt"), filepath.Join(certDir, "webui.key"),
		[]string{"proxy01"}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	env.webCerts = tlscert.NewWebStore(filepath.Join(certDir, "webui.crt"), filepath.Join(certDir, "webui.key"), webCert)
	env.notifier = &notify.Service{Store: db, Live: env.live, Catalog: catalog, Mailer: testMailer{env},
		Hostname: "proxy01", Logger: logger, Now: time.Now}
	env.backups = &backup.Service{Store: db, Live: env.live, Dir: t.TempDir(), Logger: logger, Now: time.Now}
	server := NewServer(Deps{
		Config: cfg, Live: env.live, Certificates: env.certs, WebCertificates: env.webCerts, TLS: gate, Store: db, Applier: applier, Catalog: catalog,
		Notifier: env.notifier, Backups: env.backups,
		Broker:  events.NewBroker[[]ingest.View](4),
		PTR:     ingest.NewPTRWorker(func() dnsptr.Resolver { return dnsptr.Resolver{Server: "127.0.0.1:53", Timeout: time.Second} }, db, ingest.PTRSettings{QueueSize: 1}, logger),
		Modules: modules, Renderer: renderer, Auth: auth, CSRF: env.csrf, Logger: logger, Listener: env.listener,
	})
	env.server = server
	if env.handler, err = server.Handler(); err != nil {
		t.Fatal(err)
	}
	return env
}

func createUser(t *testing.T, db *store.Store, name string, role store.Role, cost int) store.User {
	t.Helper()
	hash, err := HashPassword(testPassword, cost)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := db.Q().CreateUser(ctx, name, hash, role, time.Now()); err != nil {
		t.Fatal(err)
	}
	user, err := db.Q().UserByName(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func (e *testEnv) do(t *testing.T, method, target string, user *store.User, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request := httptest.NewRequest(method, target, body)
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if user != nil {
		request.SetBasicAuth(user.Username, testPassword)
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	e.handler.ServeHTTP(recorder, request)
	return recorder
}

func TestAuthenticationAndHeaders(t *testing.T) {
	env := newTestEnv(t)
	if response := env.do(t, http.MethodGet, "/log", nil, nil, nil); response.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", response.Code)
	}
	wrong := env.admin
	request := httptest.NewRequest(http.MethodGet, "/log", nil)
	request.SetBasicAuth(wrong.Username, "wrong password!")
	recorder := httptest.NewRecorder()
	env.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", recorder.Code)
	}

	response := env.do(t, http.MethodGet, "/log", &env.admin, nil, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("admin GET /log: %d %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "deb.debian.org") {
		t.Fatal("log entry missing from page")
	}
	for header, want := range map[string]string{
		"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": contentSecurityPolicy,
	} {
		if got := response.Header().Get(header); got != want {
			t.Errorf("%s = %q", header, got)
		}
	}
	if response := env.do(t, http.MethodGet, "/users", &env.viewer, nil, nil); response.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /users: %d", response.Code)
	}
}

func TestApprovalAsHostException(t *testing.T) {
	env := newTestEnv(t)
	target := "/approve/" + strconv.FormatInt(env.entryID, 10)
	form := url.Values{"choice": {"wildcard:.debian.org"}, "decision": {"client"}, "ttl_client": {"0"}}

	if response := env.do(t, http.MethodPost, target, &env.admin, form, nil); response.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF token: %d", response.Code)
	}
	viewerForm := cloneWith(form, csrfField, env.csrf.Token(env.viewer))
	if response := env.do(t, http.MethodPost, target, &env.viewer, viewerForm, nil); response.Code != http.StatusForbidden {
		t.Fatalf("viewer approval: %d", response.Code)
	}
	adminForm := cloneWith(form, csrfField, env.csrf.Token(env.admin))
	crossSite := map[string]string{"Sec-Fetch-Site": "cross-site"}
	if response := env.do(t, http.MethodPost, target, &env.admin, adminForm, crossSite); response.Code != http.StatusForbidden {
		t.Fatalf("cross-site approval: %d", response.Code)
	}

	response := env.do(t, http.MethodPost, target, &env.admin, adminForm, nil)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "ok=approved") {
		t.Fatalf("approval: %d %s", response.Code, response.Header().Get("Location"))
	}
	conf, err := os.ReadFile(filepath.FromSlash(env.layout.ConfFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "acl sg_client_1 src 10.0.0.5") {
		t.Fatalf("generated configuration:\n%s", conf)
	}
	domains, err := os.ReadFile(filepath.FromSlash(path.Join(env.layout.WhitelistDir, "client_1_domains.txt")))
	if err != nil || string(domains) != ".debian.org\n" {
		t.Fatalf("domains file = %q, %v", domains, err)
	}
	audit, err := env.store.Q().ListAudit(context.Background(), 0, 10)
	if err != nil || len(audit) != 1 || audit[0].Username != "admin" {
		t.Fatalf("audit = %+v, %v", audit, err)
	}
}

func TestApprovalRejectsForeignValues(t *testing.T) {
	env := newTestEnv(t)
	target := "/approve/" + strconv.FormatInt(env.entryID, 10)
	for _, choice := range []string{"domain:evil.example.com", "wildcard:.org", "url:http://deb.debian.org/", "regex:.*"} {
		form := url.Values{"choice": {choice}, "decision": {"client"}, "ttl_client": {"0"}, csrfField: {env.csrf.Token(env.admin)}}
		response := env.do(t, http.MethodPost, target, &env.admin, form, nil)
		if !strings.Contains(response.Header().Get("Location"), "err=") {
			t.Errorf("choice %q accepted: %d %s", choice, response.Code, response.Header().Get("Location"))
		}
	}
}

func TestRedirectTargetsStayLocal(t *testing.T) {
	cases := map[string]string{
		"/rules?client=1":       "/rules?client=1",
		"//evil.example.com/":   "/log",
		"https://evil.example/": "/log",
		"/\\evil":               "/log",
		"":                      "/log",
	}
	for input, want := range cases {
		if got := safeReturn(input, "/log"); got != want {
			t.Errorf("safeReturn(%q) = %q, want %q", input, got, want)
		}
	}
}

func cloneWith(values url.Values, key, value string) url.Values {
	clone := url.Values{}
	for name, list := range values {
		clone[name] = append([]string(nil), list...)
	}
	clone.Set(key, value)
	return clone
}

// usableCertAnswer returns a helper answer with a usable certificate of a
// mode: a freshly created local CA.
func usableCertAnswer(t *testing.T, mode string) string {
	t.Helper()
	now := time.Now()
	request := tlscert.CARequest{CSRRequest: tlscert.CSRRequest{CommonName: "Test CA", KeyType: "ecdsa-p256"}, ValidityYears: 1}
	certPEM, keyPEM, err := tlscert.NewCA(request, now)
	if err != nil {
		t.Fatal(err)
	}
	cert, checks, err := tlscert.Inspect(certPEM, keyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	status := tlscert.Status{CheckedAt: now, Modes: map[string]tlscert.ModeStatus{
		mode: {CertFile: "/etc/squid/ssl/" + mode + "/ca.pem", Found: true, Cert: cert, Checks: checks},
	}}
	answer, err := json.Marshal(tlscert.Response{Status: status})
	if err != nil {
		t.Fatal(err)
	}
	return string(answer)
}

// newTLSTestEnv returns an environment in which TLS inspection is in
// effect: switched on, a proxy address and a usable certificate of the
// manual mode.
func newTLSTestEnv(t *testing.T) *testEnv {
	t.Helper()
	env := newTestEnvWith(t, func(cfg *config.Config) {
		cfg.TLS.Enabled = true
		cfg.Squid.Listen = "192.0.2.10:3128"
	})
	env.certAnswer = usableCertAnswer(t, config.TLSModeManual)
	if _, err := env.certs.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	env.certCalls = nil
	return env
}

func TestLayoutShowsVersion(t *testing.T) {
	env := newTestEnv(t)
	response := env.do(t, http.MethodGet, "/", &env.viewer, nil, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("overview: %d", response.Code)
	}
	if want := `<span class="app-version">Version 1.2.3</span>`; !strings.Contains(response.Body.String(), want) {
		t.Errorf("layout misses %s", want)
	}
}
