// Package shared exports the state of patchGate that the two nodes of a pair
// have in common, and adopts the state of the partner.
package shared

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/fromix-de/libgate/sharedstate"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/patchgate/internal/presets"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// Content is the shared state. Entries refer to each other by name and
// address, because the database ids differ between the nodes. Times are Unix
// seconds, 0 means none.
type Content struct {
	// Settings is a settings file without the values of settings.WithLocal.
	Settings      string                 `json:"settings"`
	Users         []sharedstate.User     `json:"users"`
	Clients       []Client               `json:"clients"`
	Groups        []Group                `json:"groups"`
	Presets       []presets.Preset       `json:"presets"`
	Rules         []Rule                 `json:"rules"`
	Assignments   []Assignment           `json:"assignments"`
	TLSExceptions []Destination          `json:"tls_exceptions"`
	Networks      []sharedstate.Network  `json:"networks"`
	Ignored       []Ignored              `json:"ignored"`
	Ports         []Port                 `json:"ports"`
	Reactions     []sharedstate.Reaction `json:"reactions"`
}

// Client is a host with settings of its own. A host that was only seen in
// the log is not part of the state.
type Client struct {
	Address string   `json:"address"`
	Alias   string   `json:"alias,omitempty"`
	TLSMode string   `json:"tls_mode"`
	Groups  []string `json:"groups,omitempty"`
}

// Group is a group of hosts.
type Group struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	TLSBump     bool   `json:"tls_bump,omitempty"`
}

// Target is a host (by address) or a group (by name).
type Target struct {
	Client string `json:"client,omitempty"`
	Group  string `json:"group,omitempty"`
}

// Destination is a domain or wildcard with a note.
type Destination struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Note  string `json:"note,omitempty"`
	sharedstate.Origin
}

// Ignored is a destination whose blocks are not reported; without a target
// for all hosts.
type Ignored struct {
	Target
	Destination
}

// Rule is an approval.
type Rule struct {
	Target
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Port      int    `json:"port,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	TLSBump   bool   `json:"tls_bump,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	sharedstate.Origin
}

// Assignment gives a target the destinations of a preset.
type Assignment struct {
	Target
	Preset string `json:"preset"`
	sharedstate.Origin
}

// Port is an entry of the port table.
type Port struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Note     string `json:"note,omitempty"`
}

// read collects the state visible to q together with values.
func read(ctx context.Context, q store.Queries, values settings.Values, now time.Time) (*Content, error) {
	c := new(Content)
	text, err := settings.Format.Encode(values.WithLocal(settings.Values{}))
	if err != nil {
		return c, err
	}
	c.Settings = string(text)
	for _, collect := range []func(context.Context, store.Queries, time.Time) error{
		c.readUsers, c.readTargets, c.readPresets, c.readLists,
	} {
		if err := collect(ctx, q, now); err != nil {
			return c, err
		}
	}
	return c, c.Settle(now)
}

func (c *Content) readUsers(ctx context.Context, q store.Queries, _ time.Time) (err error) {
	c.Users, err = sharedstate.ReadUsers(ctx, q.Queries)
	return err
}

// readTargets collects the hosts and groups with their approvals.
func (c *Content) readTargets(ctx context.Context, q store.Queries, now time.Time) error {
	groups, err := q.ListGroups(ctx)
	if err != nil {
		return err
	}
	names := make(map[int64]string, len(groups))
	for _, g := range groups {
		names[g.ID] = g.Name
		c.Groups = append(c.Groups, Group{Name: g.Name, Description: g.Description, TLSBump: g.TLSBump})
	}
	members, err := q.Queries.Memberships(ctx)
	if err != nil {
		return err
	}
	clients, err := q.ListClients(ctx)
	if err != nil {
		return err
	}
	addresses := make(map[int64]string, len(clients))
	for _, client := range clients {
		addresses[client.ID] = client.Address
		entry := Client{Address: client.Address, Alias: client.Alias, TLSMode: string(client.TLSMode)}
		for _, id := range members[client.ID] {
			entry.Groups = append(entry.Groups, names[id])
		}
		slices.Sort(entry.Groups)
		c.Clients = append(c.Clients, entry)
	}
	target := func(t store.TargetInfo) Target {
		return Target{Client: addresses[t.ClientID], Group: names[t.GroupID]}
	}
	rules, err := q.ListRules(ctx, store.RuleFilter{}, now)
	if err != nil {
		return err
	}
	for _, r := range rules {
		entry := Rule{Target: target(r.Target), Kind: string(r.Kind), Value: r.Value, Port: r.Override.Port,
			Protocol: r.Override.Protocol, TLSBump: r.TLSBump, ExpiresAt: core.UnixTime(r.ExpiresAt),
			Origin: sharedstate.NewOrigin(r.CreatedBy, r.CreatedAt)}
		c.Rules = append(c.Rules, entry)
	}
	assignments, err := q.ListAssignments(ctx, store.RuleFilter{})
	if err != nil {
		return err
	}
	for _, a := range assignments {
		c.Assignments = append(c.Assignments, Assignment{Target: target(a.Target), Preset: a.PresetName,
			Origin: sharedstate.NewOrigin(a.CreatedBy, a.CreatedAt)})
	}
	ignored, err := q.ListIgnored(ctx)
	for _, i := range ignored {
		c.Ignored = append(c.Ignored, Ignored{Target: target(i.Target), Kind: string(i.Kind),
			Value: i.Value, Note: i.Note, Origin: sharedstate.NewOrigin(i.CreatedBy, i.CreatedAt)})
	}
	return err
}

func (c *Content) readPresets(ctx context.Context, q store.Queries, _ time.Time) error {
	document, err := presets.Export(ctx, q)
	c.Presets = document.Presets
	return err
}

func (c *Content) readLists(ctx context.Context, q store.Queries, now time.Time) error {
	exceptions, err := q.ListTLSExceptions(ctx)
	if err != nil {
		return err
	}
	for _, e := range exceptions {
		c.TLSExceptions = append(c.TLSExceptions, Destination{Kind: string(e.Kind), Value: e.Value, Note: e.Note,
			Origin: sharedstate.NewOrigin(e.CreatedBy, e.CreatedAt)})
	}
	ports, err := q.ListPorts(ctx)
	if err != nil {
		return err
	}
	for _, p := range ports {
		c.Ports = append(c.Ports, Port(p))
	}
	if c.Networks, err = sharedstate.ReadNetworks(ctx, q.Queries); err != nil {
		return err
	}
	c.Reactions, err = sharedstate.ReadReactions(ctx, q.Queries, now)
	return err
}

// Settle removes what has expired at now, then the hosts that have no
// settings (left), and brings the entries into a fixed order.
func (c *Content) Settle(now time.Time) error {
	c.Rules = slices.DeleteFunc(c.Rules, func(r Rule) bool { return sharedstate.Expired(r.ExpiresAt, now) })
	sharedstate.SettleNetworks(c.Networks, now)
	c.Reactions = sharedstate.SettleReactions(c.Reactions, now)
	used := map[string]bool{}
	for _, r := range c.Rules {
		used[r.Client] = true
	}
	for _, a := range c.Assignments {
		used[a.Client] = true
	}
	for _, i := range c.Ignored {
		used[i.Client] = true
	}
	c.Clients = slices.DeleteFunc(c.Clients, func(client Client) bool {
		return !used[client.Address] && client.Alias == "" && len(client.Groups) == 0 && client.TLSMode == string(store.TLSInherit)
	})
	errs := []error{sharedstate.Order(c.Users), sharedstate.Order(c.Clients), sharedstate.Order(c.Groups), sharedstate.Order(c.Rules), sharedstate.Order(c.Assignments),
		sharedstate.Order(c.TLSExceptions), sharedstate.Order(c.Ignored), sharedstate.Order(c.Networks), sharedstate.Order(c.Ports), sharedstate.Order(c.Reactions)}
	for _, preset := range c.Presets {
		errs = append(errs, sharedstate.Order(preset.Rules))
	}
	return errors.Join(append(errs, sharedstate.Order(c.Presets))...)
}
