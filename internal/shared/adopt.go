package shared

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/fromix-de/libgate/sharedstate"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/presets"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// Check validates every value like the web interface does. Values that end
// up in the configuration of Squid must be in their normalised form.
func (c *Content) Check() error {
	var checks sharedstate.Checker
	destination := func(what, kind, value string) {
		k, err := rule.ParseKind(kind)
		if err == nil {
			var got string
			got, err = rule.Normalize(k, value)
			err = sharedstate.Canonical(got, value, err)
		}
		checks.Report(fmt.Sprintf("%s %q", what, value), err)
	}

	checks.Users(c.Users)
	for _, client := range c.Clients {
		checks.Host(client.Address, client.Alias)
	}
	for _, g := range c.Groups {
		checks.Name("group", g.Name)
		checks.Text("group description", g.Description)
	}
	checks.Report("presets", checkPresets(c.Presets))
	for _, r := range c.Rules {
		destination("rule", r.Kind, r.Value)
		checks.Text("rule", r.CreatedBy)
	}
	for _, a := range c.Assignments {
		checks.Text("assignment", a.CreatedBy)
	}
	for _, e := range c.TLSExceptions {
		destination("tls exception", e.Kind, e.Value)
		checks.Text("tls exception", e.Note)
		checks.Text("tls exception", e.CreatedBy)
	}
	for _, i := range c.Ignored {
		destination("ignored destination", i.Kind, i.Value)
		checks.Text("ignored destination", i.Note)
		checks.Text("ignored destination", i.CreatedBy)
	}
	for _, p := range c.Ports {
		checks.Text("port", p.Note)
	}
	checks.Networks(c.Networks, false)
	checks.Reactions(c.Reactions, anomaly.Known)
	return checks.Err()
}

// checkPresets runs the checks of an import.
func checkPresets(list []presets.Preset) error {
	data, err := json.Marshal(presets.Document{Presets: list})
	if err != nil {
		return err
	}
	document, err := presets.Decode(bytes.NewReader(data), presets.JSON, int64(len(data)))
	if err != nil {
		return err
	}
	again, err := json.Marshal(document)
	if err != nil {
		return err
	}
	return sharedstate.Canonical(string(again), string(data), nil)
}

// SettingsFile is the settings file of the state.
func (c *Content) SettingsFile() string { return c.Settings }

// Write stores the state in place of the present one.
func (c *Content) Write(ctx context.Context, q store.Queries, now time.Time) error {
	if err := q.ClearShared(ctx); err != nil {
		return err
	}
	if err := sharedstate.WriteUsers(ctx, q.Queries, c.Users, now); err != nil {
		return err
	}
	groups, err := c.writeGroups(ctx, q, now)
	if err != nil {
		return err
	}
	if err := sharedstate.WriteNetworks(ctx, q.Queries, c.Networks, groups); err != nil {
		return err
	}
	clients, err := c.writeClients(ctx, q, groups, now)
	if err != nil {
		return err
	}
	assigned, err := c.writePresets(ctx, q, now)
	if err != nil {
		return err
	}
	resolve := func(t Target) (store.Target, error) {
		target := store.Target{ClientID: clients[t.Client], GroupID: groups[t.Group]}
		if (t.Client != "") != (target.ClientID > 0) || (t.Group != "") != (target.GroupID > 0) {
			return target, fmt.Errorf("shared state: unknown target %q%q", t.Client, t.Group)
		}
		return target, nil
	}
	for _, r := range c.Rules {
		target, err := resolve(r.Target)
		if err != nil {
			return err
		}
		if _, err := q.PutRule(ctx, target, rule.Kind(r.Kind), r.Value, rule.Override{Port: r.Port, Protocol: r.Protocol},
			r.TLSBump, core.FromUnix(r.ExpiresAt), r.CreatedBy, r.Time()); err != nil {
			return err
		}
	}
	for _, a := range c.Assignments {
		target, err := resolve(a.Target)
		if err != nil {
			return err
		}
		if assigned[a.Preset] == 0 {
			return fmt.Errorf("shared state: unknown preset %q", a.Preset)
		}
		if err := q.AddAssignment(ctx, target, assigned[a.Preset], a.CreatedBy, a.Time()); err != nil {
			return err
		}
	}
	for _, i := range c.Ignored {
		target, err := resolve(i.Target)
		if err != nil {
			return err
		}
		if _, err := q.AddIgnored(ctx, target, rule.Kind(i.Kind), i.Value, i.Note, i.CreatedBy, i.Time()); err != nil {
			return err
		}
	}
	return c.writeLists(ctx, q)
}

func (c *Content) writeGroups(ctx context.Context, q store.Queries, now time.Time) (map[string]int64, error) {
	present, err := q.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	ids := map[string]int64{}
	for _, g := range present {
		if !slices.ContainsFunc(c.Groups, func(wanted Group) bool { return wanted.Name == g.Name }) {
			if err := q.DeleteGroup(ctx, g.ID); err != nil {
				return nil, err
			}
			continue
		}
		ids[g.Name] = g.ID
	}
	for _, g := range c.Groups {
		if ids[g.Name] == 0 {
			if ids[g.Name], err = q.CreateGroup(ctx, g.Name, g.Description, now); err != nil {
				return nil, err
			}
		}
		if err := errors.Join(q.UpdateGroup(ctx, ids[g.Name], g.Name, g.Description),
			q.SetGroupTLSBump(ctx, ids[g.Name], g.TLSBump)); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// writeClients keeps hosts this node has seen itself; a host it only knows
// from an earlier state is removed.
func (c *Content) writeClients(ctx context.Context, q store.Queries, groups map[string]int64, now time.Time) (map[string]int64, error) {
	present, err := q.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	ids := map[string]int64{}
	for _, client := range present {
		known := slices.ContainsFunc(c.Clients, func(wanted Client) bool { return wanted.Address == client.Address })
		if !known && client.LastSeenAt.IsZero() {
			if err := q.DeleteClient(ctx, client.ID); err != nil {
				return nil, err
			}
			continue
		}
		ids[client.Address] = client.ID
	}
	for _, client := range c.Clients {
		if ids[client.Address] == 0 {
			if ids[client.Address], err = q.CreateClient(ctx, client.Address, client.Alias, now); err != nil {
				return nil, err
			}
		}
		id := ids[client.Address]
		if err := errors.Join(q.SetClientAlias(ctx, id, client.Alias), q.SetClientTLSMode(ctx, id, store.TLSMode(client.TLSMode))); err != nil {
			return nil, err
		}
		for _, name := range client.Groups {
			if groups[name] == 0 {
				return nil, fmt.Errorf("shared state: unknown group %q", name)
			}
			if err := q.AddMember(ctx, groups[name], id); err != nil {
				return nil, err
			}
		}
	}
	return ids, nil
}

func (c *Content) writePresets(ctx context.Context, q store.Queries, now time.Time) (map[string]int64, error) {
	present, err := q.ListPresets(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range present {
		if !slices.ContainsFunc(c.Presets, func(wanted presets.Preset) bool { return wanted.Name == p.Name }) {
			if err := q.DeletePreset(ctx, p.ID); err != nil {
				return nil, err
			}
		}
	}
	if err := presets.Import(ctx, q, presets.Document{Presets: c.Presets}, now); err != nil {
		return nil, err
	}
	if present, err = q.ListPresets(ctx); err != nil {
		return nil, err
	}
	ids := map[string]int64{}
	for _, p := range present {
		ids[p.Name] = p.ID
	}
	return ids, nil
}

func (c *Content) writeLists(ctx context.Context, q store.Queries) error {
	for _, e := range c.TLSExceptions {
		if _, err := q.AddTLSException(ctx, rule.Kind(e.Kind), e.Value, e.Note, e.CreatedBy, e.Time()); err != nil {
			return err
		}
	}
	for _, p := range c.Ports {
		if err := q.PutPort(ctx, store.Port(p)); err != nil {
			return err
		}
	}
	return sharedstate.WriteReactions(ctx, q.Queries, c.Reactions)
}
