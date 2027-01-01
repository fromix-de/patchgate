package squidconf

import (
	"bytes"
	"fmt"
	"html"
	"strings"
	"unicode/utf8"

	"github.com/fromix-de/patchgate/internal/config"
)

// ErrorPages are the pages Squid answers with when it does not pass a
// request on or cannot. Without Text Squid sends its own.
type ErrorPages struct {
	config.ErrorPage
	// Text returns a text in the language of the pages.
	Text func(key string, args ...any) string
}

// Texts returns the texts of a language.
type Texts func(language string) func(key string, args ...any) string

// errorPage is one of Squid's templates. text names its title and cause in
// the catalog; details are rows only this error has.
type errorPage struct {
	name, text string
	details    []errorDetail
}

// errorDetail is a row with the label errpage.<label>. Its value is a code
// that Squid replaces and, except for %D and %g, escapes for HTML.
type errorDetail struct{ label, code string }

var (
	detailSystem = errorDetail{"system", "%E"}
	detailServer = errorDetail{"server", "%I"}
	detailFTP    = []errorDetail{{"ftp_command", "%f"}, {"ftp_reply", "%F"}}
)

// errorPages are all templates of Squid 7. Squid looks for each of them in
// error_directory and complains in cache.log about a missing one.
var errorPages = []errorPage{
	{"ERR_ACCESS_DENIED", "denied", nil},
	{"ERR_FORWARDING_DENIED", "denied", nil},
	{"ERR_CACHE_ACCESS_DENIED", "login", nil},
	{"ERR_CACHE_MGR_ACCESS_DENIED", "login", nil},
	{"ERR_ACL_TIME_QUOTA_EXCEEDED", "quota", nil},
	{"ERR_CANNOT_FORWARD", "forward", nil},
	{"ERR_CONNECT_FAIL", "connect", []errorDetail{detailServer, detailSystem}},
	{"ERR_DNS_FAIL", "dns", []errorDetail{{"host", "%H"}, {"dns", "%z"}}},
	{"ERR_SECURE_CONNECT_FAIL", "tls", []errorDetail{detailServer, detailSystem, {"tls_code", "%x"}, {"tls", "%D"}}},
	{"ERR_READ_TIMEOUT", "timeout", []errorDetail{detailSystem}},
	{"ERR_LIFETIME_EXP", "timeout", nil},
	{"ERR_READ_ERROR", "network", []errorDetail{detailSystem}},
	{"ERR_WRITE_ERROR", "network", []errorDetail{detailSystem}},
	{"ERR_ZERO_SIZE_OBJECT", "response", nil},
	{"ERR_INVALID_RESP", "response", nil},
	{"ERR_INVALID_REQ", "request", nil},
	{"ERR_INVALID_URL", "request", nil},
	{"ERR_CONFLICT_HOST", "conflict", nil},
	{"ERR_PRECONDITION_FAILED", "precondition", nil},
	{"ERR_ONLY_IF_CACHED_MISS", "precondition", nil},
	{"ERR_PROTOCOL_UNKNOWN", "protocol", nil},
	{"ERR_UNSUP_HTTPVERSION", "protocol", nil},
	{"ERR_UNSUP_REQ", "protocol", nil},
	{"ERR_FTP_DISABLED", "protocol", nil},
	{"ERR_NO_RELAY", "protocol", nil},
	{"ERR_URN_RESOLVE", "protocol", nil},
	{"ERR_TOO_BIG", "too_big", nil},
	{"ERR_FTP_FAILURE", "ftp", detailFTP},
	{"ERR_FTP_PUT_ERROR", "ftp", detailFTP},
	{"ERR_FTP_UNAVAILABLE", "ftp", detailFTP},
	{"ERR_FTP_FORBIDDEN", "ftp_forbidden", detailFTP},
	{"ERR_FTP_NOT_FOUND", "ftp_not_found", detailFTP},
	{"ERR_FTP_PUT_CREATED", "ftp_stored", nil},
	{"ERR_FTP_PUT_MODIFIED", "ftp_stored", nil},
	{"ERR_AGENT_CONFIGURE", "agent", nil},
	{"ERR_AGENT_WPAD", "agent", nil},
	{"ERR_SHUTTING_DOWN", "restart", nil},
	{"ERR_SOCKET_FAILURE", "internal", []errorDetail{detailSystem}},
	{"ERR_GATEWAY_FAILURE", "internal", nil},
	{"ERR_ICAP_FAILURE", "internal", []errorDetail{detailSystem}},
	{"ERR_ESI", "internal", nil},
}

// dirListing is the template that is not an error: Squid answers with it for
// a directory on an FTP server. %g are table rows with links.
const dirListing = "ERR_DIR_LISTING"

// escapeText makes text safe for a template: for HTML, and without the
// percent sign that begins a code of Squid.
func escapeText(text string) string { return strings.ReplaceAll(html.EscapeString(text), "%", "%%") }

// write adds the pages to files and names their directory in conf. They are
// preformatted text, which is as readable in curl as in a browser.
func (p ErrorPages) write(conf *bytes.Buffer, files Files, dir string) error {
	if p.Text == nil {
		return nil
	}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeValue, err)
	}
	for _, page := range errorPages {
		files[dir+"/"+page.name] = p.page(page)
	}
	var list bytes.Buffer
	title := escapeText(p.Text("errpage.listing"))
	p.head(&list, title)
	fmt.Fprintf(&list, "<h1>%s</h1>\n<p>%%U</p>\n<pre>%%z</pre>\n<p><a href=\"../\">%s</a></p>\n<table>\n%%g\n</table>\n</body>\n</html>\n",
		title, escapeText(p.Text("errpage.listing_parent")))
	files[dir+"/"+dirListing] = list.Bytes()
	fmt.Fprintf(conf, "\n# Error pages for the clients\nerror_directory %s\n", dir)
	return nil
}

func (p ErrorPages) head(out *bytes.Buffer, title string) {
	fmt.Fprintf(out, "<!DOCTYPE html>\n<html lang=\"%s\">\n<head>\n<meta charset=\"utf-8\">\n<title>%s: %s</title>\n</head>\n<body>\n",
		escapeText(p.Language), escapeText(config.Product.Name), title)
}

func (p ErrorPages) page(page errorPage) []byte {
	var out bytes.Buffer
	title := escapeText(p.Text("errpage." + page.text + ".title"))
	p.head(&out, title)
	fmt.Fprintf(&out, "<pre style=\"white-space: pre-wrap\">\n%s\n\n%s\n%s\n\n", title,
		escapeText(p.Text("errpage."+page.text+".cause")), escapeText(p.Text("errpage.origin", config.Product.Name)))
	details := append([]errorDetail{{"url", "%U"}, {"method", "%M"}}, page.details...)
	details = append(details, errorDetail{"client", "%i"}, errorDetail{"proxy", "%h"}, errorDetail{"time", "%T"}, errorDetail{"code", page.name})
	if p.Organization != "" {
		details = append(details, errorDetail{"organization", escapeText(p.Organization)})
	}
	if p.Contact != "" {
		details = append(details, errorDetail{"contact", escapeText(p.Contact)})
	}
	labels, width := make([]string, len(details)), 0
	for i, d := range details {
		labels[i] = p.Text("errpage."+d.label) + ":"
		width = max(width, utf8.RuneCountInString(labels[i]))
	}
	for i, d := range details {
		fmt.Fprintf(&out, "%s%s  %s\n", escapeText(labels[i]), strings.Repeat(" ", width-utf8.RuneCountInString(labels[i])), d.code)
	}
	if p.Note != "" {
		fmt.Fprintf(&out, "\n%s\n", escapeText(p.Note))
	}
	out.WriteString("</pre>\n</body>\n</html>\n")
	return out.Bytes()
}
