package web

import (
	"net/url"
	"slices"
	"strconv"

	"github.com/fromix-de/libgate/webui"
)

// tableFilter limits the tables of hosts and groups.
type tableFilter struct {
	Search string
	// Member is "", "none" or an id: the group a host is in or the list a
	// group has.
	Member     string
	TLS        string
	Exceptions bool
}

// parseTableFilter reads the filter. member is the name of the parameter of
// Member, tls are the values of TLS.
func parseTableFilter(query url.Values, member string, tls []string) tableFilter {
	filter := tableFilter{Search: webui.SearchText(query), Exceptions: query.Get("exceptions") == "1"}
	value := query.Get(member)
	if id, err := strconv.ParseInt(value, 10, 64); value == "none" || err == nil && id > 0 {
		filter.Member = value
	}
	if slices.Contains(tls, query.Get("tls")) {
		filter.TLS = query.Get("tls")
	}
	return filter
}

// link returns the addresses of the pages of the table at path.
func (f tableFilter) link(path, member string) func(page int) string {
	values := url.Values{}
	for name, value := range map[string]string{"q": f.Search, member: f.Member, "tls": f.TLS} {
		if value != "" {
			values.Set(name, value)
		}
	}
	if f.Exceptions {
		values.Set("exceptions", "1")
	}
	return func(page int) string { return webui.ListURL(path, values, page) }
}

// matchesMember reports whether a row with these groups or lists is wanted.
func (f tableFilter) matchesMember(ids []int64) bool {
	switch f.Member {
	case "":
		return true
	case "none":
		return len(ids) == 0
	}
	return slices.ContainsFunc(ids, func(id int64) bool { return strconv.FormatInt(id, 10) == f.Member })
}
