package store

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	core "github.com/fromix-de/libgate/store"

	"github.com/fromix-de/patchgate/internal/rule"
)

func TestNetworksMakeMembers(t *testing.T) {
	ctx, now := context.Background(), time.Unix(1_700_000_000, 0)
	q := openTestStore(t).Q()
	must := func(id int64, err error) int64 {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	servers, lab, empty := must(q.CreateGroup(ctx, "Servers", "", now)), must(q.CreateGroup(ctx, "Lab", "", now)), must(q.CreateGroup(ctx, "Empty", "", now))
	member := must(q.CreateClient(ctx, "10.0.1.5", "", now))
	covered := must(q.CreateClient(ctx, "10.0.1.6", "", now))
	excluded := must(q.CreateClient(ctx, "10.0.1.7", "", now))
	if err := q.AddMember(ctx, servers, member); err != nil {
		t.Fatal(err)
	}
	must(q.CreateNetwork(ctx, core.Network{Prefix: netip.MustParsePrefix("10.0.1.0/24"), Active: true, CreatedBy: "admin", CreatedAt: now,
		ExpiresAt: now.Add(time.Hour), GroupIDs: []int64{servers, lab}, Excluded: []netip.Addr{netip.MustParseAddr("10.0.1.7")}}))
	if _, err := q.PutRule(ctx, GroupTarget(lab), rule.Domain, "example.com", rule.Override{}, false, time.Time{}, "admin", now); err != nil {
		t.Fatal(err)
	}

	members, err := q.Memberships(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	both := []int64{servers, lab}
	if !slices.Equal(members[member], both) || !slices.Equal(members[covered], both) || len(members[excluded]) != 0 {
		t.Errorf("memberships = %v", members)
	}
	groups, through, err := q.GroupsOfClient(ctx, member, now)
	if err != nil || len(groups) != 2 || through[lab].ID == 0 || through[servers].ID != 0 {
		t.Errorf("groups = %+v, through %+v, %v", groups, through, err)
	}
	policy, err := q.LoadPolicy(ctx, now)
	if err != nil || len(policy.Groups) != 2 || policy.Groups[1].ID != lab || len(policy.Groups[1].Entries) != 1 {
		t.Fatalf("policy = %+v, %v (the empty group is %d)", policy.Groups, err, empty)
	}
	sources, err := policy.Groups[0].Sources()
	if err != nil || slices.Contains(sources, netip.MustParsePrefix("10.0.1.7/32")) || len(sources) != 8 {
		t.Errorf("sources = %v, %v", sources, err)
	}
	// After the end the stored members are left.
	later := now.Add(2 * time.Hour)
	if policy, err = q.LoadPolicy(ctx, later); err != nil || len(policy.Groups) != 1 || len(policy.Groups[0].Networks) != 0 {
		t.Errorf("policy after the end = %+v, %v", policy.Groups, err)
	}
	if members, err = q.Memberships(ctx, later); err != nil || len(members[covered]) != 0 || len(members[member]) != 1 {
		t.Errorf("memberships after the end = %v, %v", members, err)
	}
}
