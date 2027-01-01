package squidconf

import (
	"regexp"
	"strings"
	"testing"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/locales"
	"github.com/fromix-de/patchgate/internal/store"
)

// squidTemplates are the files in share/squid/errors/templates of the
// package squid-7.7. Compare the list when the package changes.
const squidTemplates = `ERR_ACCESS_DENIED ERR_ACL_TIME_QUOTA_EXCEEDED ERR_AGENT_CONFIGURE ERR_AGENT_WPAD
ERR_CACHE_ACCESS_DENIED ERR_CACHE_MGR_ACCESS_DENIED ERR_CANNOT_FORWARD ERR_CONFLICT_HOST ERR_CONNECT_FAIL
ERR_DIR_LISTING ERR_DNS_FAIL ERR_ESI ERR_FORWARDING_DENIED ERR_FTP_DISABLED ERR_FTP_FAILURE ERR_FTP_FORBIDDEN
ERR_FTP_NOT_FOUND ERR_FTP_PUT_CREATED ERR_FTP_PUT_ERROR ERR_FTP_PUT_MODIFIED ERR_FTP_UNAVAILABLE
ERR_GATEWAY_FAILURE ERR_ICAP_FAILURE ERR_INVALID_REQ ERR_INVALID_RESP ERR_INVALID_URL ERR_LIFETIME_EXP
ERR_NO_RELAY ERR_ONLY_IF_CACHED_MISS ERR_PRECONDITION_FAILED ERR_PROTOCOL_UNKNOWN ERR_READ_ERROR
ERR_READ_TIMEOUT ERR_SECURE_CONNECT_FAIL ERR_SHUTTING_DOWN ERR_SOCKET_FAILURE ERR_TOO_BIG
ERR_UNSUP_HTTPVERSION ERR_UNSUP_REQ ERR_URN_RESOLVE ERR_WRITE_ERROR ERR_ZERO_SIZE_OBJECT`

func TestErrorPages(t *testing.T) {
	catalog, err := locales.Load("", "de")
	if err != nil {
		t.Fatal(err)
	}
	layout := Layout{ConfFile: "/c/patchgate.conf", WhitelistDir: "/w"}
	cfg := config.Defaults()
	cfg.Squid.ErrorPage = config.ErrorPage{Organization: `Amt <b> & 100 %s`, Contact: "Tel. 1", Note: "Zeile 1\nZeile %U"}
	for _, language := range catalog.Languages() {
		cfg.Squid.ErrorPage.Language = language
		files, err := Render(store.Policy{}, layout, NewOptions(cfg, false, locales.Texts(catalog)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(files[layout.ConfFile]), "\nerror_directory /w\n") {
			t.Error("error_directory is missing")
		}
		codes := regexp.MustCompile(`%.`)
		for name := range strings.FieldsSeq(squidTemplates) {
			page := string(files["/w/"+name])
			if page == "" || !managedFilePattern.MatchString(name) {
				t.Errorf("%s: no page", name)
				continue
			}
			if strings.Contains(page, "errpage.") {
				t.Errorf("%s (%s): text is missing:\n%s", name, language, page)
			}
			for _, code := range codes.FindAllString(page, -1) {
				if !strings.Contains("%% %U %M %i %h %T %E %I %H %z %x %D %f %F %g", code) {
					t.Errorf("%s: unknown code %s", name, code)
				}
			}
			delete(files, "/w/"+name)
			if name == dirListing {
				continue
			}
			for _, want := range []string{"Amt &lt;b&gt; &amp; 100 %%s\n", "  Tel. 1\n", "Zeile 1\nZeile %%U\n", name} {
				if !strings.Contains(page, want) {
					t.Errorf("%s: %q is missing:\n%s", name, want, page)
				}
			}
		}
		for name := range files {
			if strings.HasPrefix(name, "/w/ERR_") {
				t.Errorf("%s is not a template of Squid", name)
			}
		}
	}
}

func TestErrorPageLimits(t *testing.T) {
	for name, page := range map[string]config.ErrorPage{
		"line break":    {Contact: "a\nb"},
		"control":       {Note: "a\x1b[31m"},
		"too long":      {Organization: strings.Repeat("ä", config.MaxErrorPageLine+1)},
		"invalid UTF-8": {Organization: "\xff"},
		"long note":     {Note: strings.Repeat("a", config.MaxErrorPageNote+1)},
	} {
		if page.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := (config.ErrorPage{Organization: strings.Repeat("ä", config.MaxErrorPageLine), Note: "a\nb"}).Validate(); err != nil {
		t.Error(err)
	}
}
