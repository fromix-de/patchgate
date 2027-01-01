package store

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/fromix-de/libgate/netset"
	core "github.com/fromix-de/libgate/store"
)

// The hosts of an approved network are members of its groups as if they had
// been added one by one. Approvals add up: a host in several networks and
// groups may reach what any of them allows.

// Memberships returns the group ids of every client that is in a group at
// now, by itself or through a network. The core has the stored members alone.
func (q Queries) Memberships(ctx context.Context, now time.Time) (map[int64][]int64, error) {
	members, err := q.Queries.Memberships(ctx)
	if err != nil {
		return nil, err
	}
	networks, err := q.ActiveNetworks(ctx, now)
	if err != nil || len(networks) == 0 {
		return members, err
	}
	clients, err := q.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	for _, client := range clients {
		address, err := netip.ParseAddr(client.Address)
		if err != nil {
			return nil, fmt.Errorf("client %d: %w", client.ID, err)
		}
		for _, network := range networks {
			if !network.Covers(address) {
				continue
			}
			for _, group := range network.GroupIDs {
				if !slices.Contains(members[client.ID], group) {
					members[client.ID] = append(members[client.ID], group)
				}
			}
		}
	}
	return members, nil
}

// GroupsOfClient returns the groups a client belongs to at now. through has
// the network of every group it is in without being a member itself.
func (q Queries) GroupsOfClient(ctx context.Context, clientID int64, now time.Time) (groups []Group, through map[int64]core.Network, err error) {
	client, err := q.ClientByID(ctx, clientID)
	if err != nil {
		return nil, nil, err
	}
	address, err := netip.ParseAddr(client.Address)
	if err != nil {
		return nil, nil, fmt.Errorf("client %d: %w", clientID, err)
	}
	members, err := q.Queries.Memberships(ctx)
	if err != nil {
		return nil, nil, err
	}
	networks, err := q.ActiveNetworks(ctx, now)
	if err != nil {
		return nil, nil, err
	}
	all, err := q.ListGroups(ctx)
	through = map[int64]core.Network{}
	for _, group := range all {
		if slices.Contains(members[clientID], group.ID) {
			groups = append(groups, group)
			continue
		}
		for _, network := range networks {
			if network.Covers(address) && slices.Contains(network.GroupIDs, group.ID) {
				groups, through[group.ID] = append(groups, group), network
				break
			}
		}
	}
	return groups, through, err
}

// Sources returns the addresses of a target: its hosts and the networks
// without the addresses excluded from them.
func (t PolicyTarget) Sources() ([]netip.Prefix, error) {
	var set []netip.Prefix
	for _, text := range t.Addresses {
		address, err := netip.ParseAddr(text)
		if err != nil {
			return nil, err
		}
		set = append(set, netset.Host(address))
	}
	for _, network := range t.Networks {
		set = append(set, network.Covered()...)
	}
	return netset.Reduce(set), nil
}

// DecryptedSources returns the addresses whose TLS connections are decrypted
// on https ports: hosts and networks of a decrypting group, unless the own
// mode of the host says otherwise, and clients with mode "bump". Clients with
// mode "splice" are never among them, whatever their groups say.
func (p Policy) DecryptedSources() ([]netip.Prefix, error) {
	var set, never, always []netip.Prefix
	for _, group := range p.Groups {
		if !group.TLSBump {
			continue
		}
		sources, err := group.Sources()
		if err != nil {
			return nil, err
		}
		set = append(set, sources...)
	}
	for _, client := range p.Clients {
		sources, err := client.Sources()
		if err != nil {
			return nil, err
		}
		switch client.TLSMode {
		case TLSSplice:
			never = append(never, sources...)
		case TLSBump:
			always = append(always, sources...)
		}
	}
	return netset.Reduce(append(netset.Subtract(set, never), always...)), nil
}

// NetworksOfGroup returns the networks of a group in force at now.
func (q Queries) NetworksOfGroup(ctx context.Context, groupID int64, now time.Time) ([]core.Network, error) {
	networks, err := q.ActiveNetworks(ctx, now)
	return slices.DeleteFunc(networks, func(n core.Network) bool { return !slices.Contains(n.GroupIDs, groupID) }), err
}
