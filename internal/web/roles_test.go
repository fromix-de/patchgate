package web

import (
	"testing"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui/webuitest"
)

// TestRolesReachTheirForms: approving is open to more roles than editing the
// rules; whoever only manages the system decides about neither.
func TestRolesReachTheirForms(t *testing.T) {
	env := newTestEnv(t)
	users := []string{"admin", "viewer"}
	for _, role := range []core.Role{core.RoleSystem, core.RoleRules, core.RoleApproval, core.RoleAudit} {
		createUser(t, env.store, string(role), role, 10)
		users = append(users, string(role))
	}
	const approve, rules = "admin rules approval", "admin rules"
	env.browsers.CheckAccess(t, users, map[string]string{
		"GET /rules": "admin system rules approval audit viewer", "GET /settings?tab=tls": "admin system rules audit",
		"POST /approve/99": approve, "POST /ignored/99/delete": approve, "POST /log/open/99/dismiss": approve, "POST /rules/99/extend": approve,
		"POST /clients": approve, "POST /clients/99": approve, "POST /clients/99/delete": approve, "POST /clients/99/groups/add": approve,
		"POST /groups/99/members": approve, "POST /groups/99/members/99/delete": approve,
		"POST /rules": rules, "POST /rules/99/delete": rules, "POST /assignments/99/delete": rules, "POST /clients/99/presets/toggle": rules,
		"POST /groups": rules, "POST /groups/99": rules, "POST /groups/99/delete": rules, "POST /groups/99/presets/toggle": rules, "POST /groups/bulk": rules,
		"POST /presets/99/delete": rules, "POST /presets/99/rules": rules, "POST /settings/tls": rules, "POST /settings/ports": rules,
	})
	webuitest.OnlyOpenForms(t, "server.go")
}
