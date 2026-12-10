package store

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
)

// Entry is a kind/value pair as used by the configuration generator.
type Entry struct {
	Kind     rule.Kind
	Value    string
	Override rule.Override // only set for rules of clients and groups
	// TLSBump asks to decrypt connections to the destination; only set for
	// domain kinds in rules of clients and groups.
	TLSBump bool
}

// PolicyTarget is a client or group with everything that is allowed for it.
type PolicyTarget struct {
	ID        int64
	Addresses []string // one address for a client, all members for a group
	Entries   []Entry
	PresetIDs []int64
	TLSBump   bool    // groups: decrypt for all members
	TLSMode   TLSMode // clients: inherit, bump or splice
}

// PolicyPreset is a preset with its entries.
type PolicyPreset struct {
	ID      int64
	Entries []Entry
	NoBump  bool
	// ForceBump decrypts connections to the preset's domains.
	ForceBump bool
}

// Policy is the complete set of currently effective permissions.
type Policy struct {
	Clients []PolicyTarget
	Groups  []PolicyTarget
	Presets []PolicyPreset
	Ports   []Port
	// TLSExceptions are destinations that are never decrypted.
	TLSExceptions []Entry
}

// DecryptedAddresses returns the client addresses whose TLS connections are
// decrypted on https ports: members of a decrypting group whose own mode is
// "inherit", and clients with mode "bump". Clients with mode "splice" are
// never in the list, whatever their groups say.
func (p Policy) DecryptedAddresses() []string {
	modes := make(map[string]TLSMode, len(p.Clients))
	for _, client := range p.Clients {
		for _, address := range client.Addresses {
			modes[address] = client.TLSMode
		}
	}
	set := map[string]struct{}{}
	for _, group := range p.Groups {
		if !group.TLSBump {
			continue
		}
		for _, address := range group.Addresses {
			if mode, ok := modes[address]; !ok || mode == TLSInherit || mode == "" {
				set[address] = struct{}{}
			}
		}
	}
	for address, mode := range modes {
		if mode == TLSBump {
			set[address] = struct{}{}
		}
	}
	addresses := make([]string, 0, len(set))
	for address := range set {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	return addresses
}

// LoadPolicy reads the effective policy at time now.
func (q Queries) LoadPolicy(ctx context.Context, now time.Time) (Policy, error) {
	var policy Policy
	var err error
	if policy.Clients, err = q.policyClients(ctx); err != nil {
		return Policy{}, err
	}
	if policy.Groups, err = q.policyGroups(ctx); err != nil {
		return Policy{}, err
	}
	if policy.Presets, err = q.policyPresets(ctx); err != nil {
		return Policy{}, err
	}
	if err := q.attachRules(ctx, &policy, now); err != nil {
		return Policy{}, err
	}
	if err := q.attachAssignments(ctx, &policy); err != nil {
		return Policy{}, err
	}
	if policy.Ports, err = q.ListPorts(ctx); err != nil {
		return Policy{}, err
	}
	exceptions, err := q.ListTLSExceptions(ctx)
	if err != nil {
		return Policy{}, err
	}
	for _, exception := range exceptions {
		policy.TLSExceptions = append(policy.TLSExceptions, Entry{Kind: exception.Kind, Value: exception.Value})
	}
	return policy, nil
}

func (q Queries) policyClients(ctx context.Context) ([]PolicyTarget, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT id, address, tls_mode FROM clients ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("policy clients: %w", err)
	}
	defer rows.Close()
	var targets []PolicyTarget
	for rows.Next() {
		var target PolicyTarget
		var address string
		if err := rows.Scan(&target.ID, &address, &target.TLSMode); err != nil {
			return nil, fmt.Errorf("scan policy client: %w", err)
		}
		target.Addresses = []string{address}
		targets = append(targets, target)
	}
	return targets, rows.Err()
}

func (q Queries) policyGroups(ctx context.Context) ([]PolicyTarget, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT g.id, g.tls_bump, c.address FROM groups g
		JOIN client_groups m ON m.group_id = g.id
		JOIN clients c ON c.id = m.client_id
		ORDER BY g.id, c.address`)
	if err != nil {
		return nil, fmt.Errorf("policy groups: %w", err)
	}
	defer rows.Close()
	var targets []PolicyTarget
	for rows.Next() {
		var groupID int64
		var bump bool
		var address string
		if err := rows.Scan(&groupID, &bump, &address); err != nil {
			return nil, fmt.Errorf("scan policy group: %w", err)
		}
		if len(targets) == 0 || targets[len(targets)-1].ID != groupID {
			targets = append(targets, PolicyTarget{ID: groupID, TLSBump: bump})
		}
		last := &targets[len(targets)-1]
		last.Addresses = append(last.Addresses, address)
	}
	return targets, rows.Err()
}

func (q Queries) policyPresets(ctx context.Context) ([]PolicyPreset, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT r.preset_id, p.tls_mode, r.kind, r.value
		FROM preset_rules r JOIN presets p ON p.id = r.preset_id ORDER BY r.preset_id, r.kind, r.value`)
	if err != nil {
		return nil, fmt.Errorf("policy presets: %w", err)
	}
	defer rows.Close()
	var presets []PolicyPreset
	for rows.Next() {
		var presetID int64
		var mode TLSMode
		var entry Entry
		if err := rows.Scan(&presetID, &mode, &entry.Kind, &entry.Value); err != nil {
			return nil, fmt.Errorf("scan policy preset: %w", err)
		}
		if len(presets) == 0 || presets[len(presets)-1].ID != presetID {
			presets = append(presets, PolicyPreset{ID: presetID, NoBump: mode == TLSSplice, ForceBump: mode == TLSBump})
		}
		last := &presets[len(presets)-1]
		last.Entries = append(last.Entries, entry)
	}
	return presets, rows.Err()
}

func (q Queries) attachRules(ctx context.Context, policy *Policy, now time.Time) error {
	rows, err := q.q.QueryContext(ctx, `SELECT COALESCE(client_id, 0), COALESCE(group_id, 0), kind, value, port, protocol, tls_bump FROM rules
		WHERE expires_at IS NULL OR expires_at > ? ORDER BY id`, unixTime(now))
	if err != nil {
		return fmt.Errorf("policy rules: %w", err)
	}
	defer rows.Close()
	clients, groups := indexTargets(policy.Clients), indexTargets(policy.Groups)
	for rows.Next() {
		var clientID, groupID int64
		var entry Entry
		if err := rows.Scan(&clientID, &groupID, &entry.Kind, &entry.Value, &entry.Override.Port, &entry.Override.Protocol, &entry.TLSBump); err != nil {
			return fmt.Errorf("scan policy rule: %w", err)
		}
		if target := lookupTarget(policy, clients, groups, clientID, groupID); target != nil {
			target.Entries = append(target.Entries, entry)
		}
	}
	return rows.Err()
}

func (q Queries) attachAssignments(ctx context.Context, policy *Policy) error {
	rows, err := q.q.QueryContext(ctx,
		"SELECT COALESCE(client_id, 0), COALESCE(group_id, 0), preset_id FROM preset_assignments ORDER BY preset_id")
	if err != nil {
		return fmt.Errorf("policy assignments: %w", err)
	}
	defer rows.Close()
	clients, groups := indexTargets(policy.Clients), indexTargets(policy.Groups)
	for rows.Next() {
		var clientID, groupID, presetID int64
		if err := rows.Scan(&clientID, &groupID, &presetID); err != nil {
			return fmt.Errorf("scan policy assignment: %w", err)
		}
		if target := lookupTarget(policy, clients, groups, clientID, groupID); target != nil {
			target.PresetIDs = append(target.PresetIDs, presetID)
		}
	}
	return rows.Err()
}

func indexTargets(targets []PolicyTarget) map[int64]int {
	index := make(map[int64]int, len(targets))
	for position, target := range targets {
		index[target.ID] = position
	}
	return index
}

// lookupTarget returns the policy target for a rule or assignment. Groups
// without members are not part of the policy and yield nil.
func lookupTarget(policy *Policy, clients, groups map[int64]int, clientID, groupID int64) *PolicyTarget {
	if clientID > 0 {
		if position, ok := clients[clientID]; ok {
			return &policy.Clients[position]
		}
		return nil
	}
	if position, ok := groups[groupID]; ok {
		return &policy.Groups[position]
	}
	return nil
}
