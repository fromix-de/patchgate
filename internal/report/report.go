// Package report collects the approved state of the proxy for the system
// documentation: the allow lists in use, the destinations every host may reach with
// their sources, the port table and the global TLS exceptions.
//
// The model holds only data; internal/report/render.go writes it.
package report

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/pairstate"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// Report is the approved state at one point in time.
type Report struct {
	Presets       []Preset // assigned allow lists, by name
	Hosts         []Host   // all hosts, by display name
	Ports         []store.Port
	TLSExceptions []store.TLSException
	Networks      []core.Network // approved networks in force
	GroupNames    map[int64]string
	GroupCount    int
	RuleCount     int       // rules of hosts and groups that have not expired
	LastChange    time.Time // latest change of the approvals in the audit log; zero without one
}

// PolicyActions are the audit actions that change approvals, groups, hosts,
// ports or TLS exceptions. Downloads and settings are not changes of the
// approved state. The state of the partner brings its approvals with it.
var PolicyActions = []string{"rule.", "preset.", "assignment.", "group.", "network.", "client.", "port.", "tls.exception.", pairstate.ActionAdopt}

// Preset is an allow list that is assigned to at least one group or host.
type Preset struct {
	Name        string
	Description string
	TLSMode     store.TLSMode
	UsedBy      []Use
	Entries     []store.PresetRule
}

// Use is a group or a host an allow list is assigned to.
type Use struct {
	Name    string
	IsGroup bool
	Members int // hosts of a group
}

// Host is a client with every destination it may reach.
type Host struct {
	Name         string
	Address      string
	PTR          string
	Groups       []string
	TLSMode      store.TLSMode
	TLSViaGroups []string // groups that decrypt, for TLS mode "inherit"
	Destinations []Destination
}

// TLS markings of a destination; without one the host decides.
const (
	TLSAlways = "always" // a rule or an allow list decrypts the destination
	TLSNever  = "never"  // an allow list never decrypts the destination
)

// Destination is one approved destination of a host. Approvals of the same
// destination from several sources are merged.
type Destination struct {
	Kind      rule.Kind
	Value     string
	Override  rule.Override
	Sources   []Source
	ExpiresAt time.Time // zero means permanent
	TLS       string
}

// Source kinds.
const (
	SourceHost   = "host"   // rule of the host
	SourceGroup  = "group"  // rule of a group of the host
	SourcePreset = "preset" // entry of an allow list
)

// Source names where an approval of a destination comes from.
type Source struct {
	Kind   string
	Preset string // allow list, for SourcePreset
	Group  string // group of the rule or group the allow list is assigned to
}

// Build reads the approved state at time now. Expired rules are left out.
func Build(ctx context.Context, q store.Queries, now time.Time) (Report, error) {
	data, err := load(ctx, q, now)
	if err != nil {
		return Report{}, err
	}
	report := Report{
		Ports:         data.ports,
		TLSExceptions: data.exceptions,
		GroupCount:    len(data.groups),
		RuleCount:     len(data.rules),
		LastChange:    data.lastChange,
	}
	if report.Networks, err = q.ActiveNetworks(ctx, now); err != nil {
		return Report{}, err
	}
	report.GroupNames = make(map[int64]string, len(data.groups))
	for id, group := range data.groups {
		report.GroupNames[id] = group.Name
	}
	report.Presets = usedPresets(data)
	for _, client := range data.clients {
		report.Hosts = append(report.Hosts, buildHost(data, client))
	}
	sort.SliceStable(report.Hosts, func(i, j int) bool {
		return strings.ToLower(report.Hosts[i].Name) < strings.ToLower(report.Hosts[j].Name)
	})
	return report, nil
}

// snapshot is everything Build reads from the store.
type snapshot struct {
	clients     []store.Client
	groups      map[int64]store.Group
	memberships map[int64][]int64
	presets     map[int64]store.Preset
	entries     map[int64][]store.PresetRule
	assignments []store.Assignment
	rules       []store.Rule
	ports       []store.Port
	exceptions  []store.TLSException
	lastChange  time.Time
}

func load(ctx context.Context, q store.Queries, now time.Time) (snapshot, error) {
	var data snapshot
	var err error
	if data.clients, err = q.ListClients(ctx); err != nil {
		return snapshot{}, err
	}
	groups, err := q.ListGroups(ctx)
	if err != nil {
		return snapshot{}, err
	}
	data.groups = make(map[int64]store.Group, len(groups))
	for _, group := range groups {
		data.groups[group.ID] = group
	}
	if data.memberships, err = q.Memberships(ctx, now); err != nil {
		return snapshot{}, err
	}
	presets, err := q.ListPresets(ctx)
	if err != nil {
		return snapshot{}, err
	}
	data.presets = make(map[int64]store.Preset, len(presets))
	for _, preset := range presets {
		data.presets[preset.ID] = preset
	}
	if data.assignments, err = q.ListAssignments(ctx, store.RuleFilter{}); err != nil {
		return snapshot{}, err
	}
	data.entries = map[int64][]store.PresetRule{}
	for _, assignment := range data.assignments {
		if _, ok := data.entries[assignment.PresetID]; ok {
			continue
		}
		if data.entries[assignment.PresetID], err = q.PresetRules(ctx, assignment.PresetID); err != nil {
			return snapshot{}, err
		}
	}
	if data.rules, err = q.ListRules(ctx, store.RuleFilter{}, now); err != nil {
		return snapshot{}, err
	}
	if data.ports, err = q.ListPorts(ctx); err != nil {
		return snapshot{}, err
	}
	if data.exceptions, err = q.ListTLSExceptions(ctx); err != nil {
		return snapshot{}, err
	}
	if data.lastChange, err = q.LastAuditOf(ctx, PolicyActions); err != nil {
		return snapshot{}, err
	}
	return data, nil
}

// usedPresets returns the assigned allow lists with the groups and hosts
// that use them.
func usedPresets(data snapshot) []Preset {
	byID := map[int64]*Preset{}
	for _, assignment := range data.assignments {
		preset, ok := byID[assignment.PresetID]
		if !ok {
			stored := data.presets[assignment.PresetID]
			preset = &Preset{Name: stored.Name, Description: stored.Description, TLSMode: stored.TLSMode,
				Entries: data.entries[assignment.PresetID]}
			byID[assignment.PresetID] = preset
		}
		use := Use{Name: assignment.Target.Name, IsGroup: assignment.Target.IsGroup()}
		if use.IsGroup {
			use.Members = data.groups[assignment.Target.GroupID].MemberCount
		}
		preset.UsedBy = append(preset.UsedBy, use)
	}
	presets := make([]Preset, 0, len(byID))
	for _, preset := range byID {
		sort.SliceStable(preset.UsedBy, func(i, j int) bool {
			if preset.UsedBy[i].IsGroup != preset.UsedBy[j].IsGroup {
				return preset.UsedBy[i].IsGroup
			}
			return strings.ToLower(preset.UsedBy[i].Name) < strings.ToLower(preset.UsedBy[j].Name)
		})
		presets = append(presets, *preset)
	}
	sort.Slice(presets, func(i, j int) bool { return strings.ToLower(presets[i].Name) < strings.ToLower(presets[j].Name) })
	return presets
}

// buildHost merges the rules of the host, the rules of its groups and the
// allow lists assigned to the host or its groups.
func buildHost(data snapshot, client store.Client) Host {
	host := Host{Name: client.DisplayName(), Address: client.Address, PTR: client.PTR, TLSMode: client.TLSMode}
	groupIDs := data.memberships[client.ID]
	for _, id := range groupIDs {
		group := data.groups[id]
		host.Groups = append(host.Groups, group.Name)
		if group.TLSBump {
			host.TLSViaGroups = append(host.TLSViaGroups, group.Name)
		}
	}
	sort.Strings(host.Groups)
	sort.Strings(host.TLSViaGroups)

	merger := newMerger()
	for _, item := range data.rules {
		switch {
		case item.Target.ClientID == client.ID:
			merger.addRule(item, Source{Kind: SourceHost})
		case item.Target.IsGroup() && containsID(groupIDs, item.Target.GroupID):
			merger.addRule(item, Source{Kind: SourceGroup, Group: item.Target.Name})
		}
	}
	for _, assignment := range data.assignments {
		source := Source{Kind: SourcePreset, Preset: assignment.PresetName}
		switch {
		case assignment.Target.ClientID == client.ID:
		case assignment.Target.IsGroup() && containsID(groupIDs, assignment.Target.GroupID):
			source.Group = assignment.Target.Name
		default:
			continue
		}
		preset := data.presets[assignment.PresetID]
		for _, entry := range data.entries[assignment.PresetID] {
			merger.addPresetEntry(entry, preset.TLSMode, source)
		}
	}
	host.Destinations = merger.destinations()
	return host
}

func containsID(ids []int64, id int64) bool {
	return slices.Contains(ids, id)
}

// merger collects destinations and joins approvals of the same destination.
type merger struct {
	byKey map[string]*Destination
	// never records destinations an allow list with "never inspect" covers;
	// as in Squid's decision order, "never" takes precedence over "always".
	never map[string]bool
}

func newMerger() *merger {
	return &merger{byKey: map[string]*Destination{}, never: map[string]bool{}}
}

func destinationKey(kind rule.Kind, value string, override rule.Override) string {
	return string(kind) + "|" + value + "|" + strconv.Itoa(override.Port) + "|" + override.Protocol
}

func (m *merger) destination(kind rule.Kind, value string, override rule.Override) (*Destination, string) {
	key := destinationKey(kind, value, override)
	destination, ok := m.byKey[key]
	if !ok {
		destination = &Destination{Kind: kind, Value: value, Override: override}
		m.byKey[key] = destination
	}
	return destination, key
}

func (m *merger) addRule(item store.Rule, source Source) {
	destination, _ := m.destination(item.Kind, item.Value, item.Override)
	destination.Sources = append(destination.Sources, source)
	destination.ExpiresAt = laterExpiry(destination, item.ExpiresAt)
	if item.TLSBump {
		destination.TLS = TLSAlways
	}
}

func (m *merger) addPresetEntry(entry store.PresetRule, mode store.TLSMode, source Source) {
	destination, key := m.destination(entry.Kind, entry.Value, rule.Override{})
	destination.Sources = append(destination.Sources, source)
	destination.ExpiresAt = laterExpiry(destination, time.Time{})
	switch mode {
	case store.TLSSplice:
		m.never[key] = true
	case store.TLSBump:
		destination.TLS = TLSAlways
	}
}

// laterExpiry keeps a destination permanent once one source is permanent.
// The first source sets the expiry; later sources may only extend it.
func laterExpiry(destination *Destination, expires time.Time) time.Time {
	if len(destination.Sources) == 1 {
		return expires
	}
	if destination.ExpiresAt.IsZero() || expires.IsZero() {
		return time.Time{}
	}
	if expires.After(destination.ExpiresAt) {
		return expires
	}
	return destination.ExpiresAt
}

func (m *merger) destinations() []Destination {
	destinations := make([]Destination, 0, len(m.byKey))
	for key, destination := range m.byKey {
		if m.never[key] {
			destination.TLS = TLSNever
		}
		destinations = append(destinations, *destination)
	}
	sort.Slice(destinations, func(i, j int) bool {
		a, b := destinations[i], destinations[j]
		if sortValue(a.Value) != sortValue(b.Value) {
			return sortValue(a.Value) < sortValue(b.Value)
		}
		return destinationKey(a.Kind, a.Value, a.Override) < destinationKey(b.Kind, b.Value, b.Override)
	})
	return destinations
}

// sortValue orders wildcards (".example.org") next to their domain.
func sortValue(value string) string {
	return strings.TrimPrefix(strings.ToLower(value), ".")
}
