package web

import (
	"context"
	"net/url"
	"strconv"
	"time"

	"github.com/fromix-de/patchgate/internal/store"
)

// The throughput picture of the overview shows the requests of the last 24
// hours as strands: from the busiest hosts into patchGate and from patchGate
// to the busiest destinations. Blocked requests end at the gate. The two
// sides are totals per host and per destination, not pairs of them: the
// picture says how much passes, not who reaches what.

const (
	flowRows     = 4    // hosts and destinations shown by name
	flowRowStep  = 62   // vertical distance of the rows
	flowTop      = 24   // top edge of the first row
	flowNodeH    = 44   // height of a row box
	flowMaxWidth = 26.0 // stroke width of all requests
	flowMinWidth = 2.0
)

// flowNode is a row of one side: a host or a destination.
type flowNode struct {
	Label  string
	Sub    int64 // requests
	Href   string
	Y      int // top of the box
	Mid    int // centre of the box
	LabelY int // base lines of the two text lines
	SubY   int
	Width  float64
	GateY  float64 // where the strand meets the gate
	More   bool    // the rest that is not shown by name
	Mono   bool
}

// flowPicture is everything the template draws.
type flowPicture struct {
	Height    int
	GateY     int
	GateH     int
	GateMid   int
	Hosts     []flowNode
	Targets   []flowNode
	Denied    int64
	DeniedW   float64
	DeniedY   int
	DeniedMid float64 // where the blocked strand leaves the gate
	DeniedRow int     // centre of its label row
	DeniedLY  int
	DeniedSY  int
	Requests  int64
}

// flowLabel shortens a name to the room beside a strand.
func flowLabel(name string, room int) string {
	r := []rune(name)
	if len(r) <= room {
		return name
	}
	return string(r[:room-1]) + "…"
}

func (s *Server) loadFlow(ctx context.Context, clients []store.Client, now time.Time) (*flowPicture, error) {
	q := s.store.Q()
	from, to := now.Add(-24*time.Hour), now.Add(time.Hour)
	totals, err := q.Totals(ctx, from, to)
	if err != nil || totals.Requests == 0 {
		return nil, err
	}
	hosts, err := q.TopClients(ctx, from, to, store.ByRequests, flowRows)
	if err != nil {
		return nil, err
	}
	targets, err := q.TopHosts(ctx, from, to, store.ByRequests, flowRows)
	if err != nil {
		return nil, err
	}
	byAddress := make(map[string]store.Client, len(clients))
	for _, c := range clients {
		byAddress[c.Address] = c
	}
	return buildFlow(totals.Requests, totals.Denied, hosts, targets, byAddress), nil
}

// buildFlow lays out the picture; it is separate from loadFlow for tests.
func buildFlow(requests, denied int64, hosts, targets []store.StatsCount, clients map[string]store.Client) *flowPicture {
	p := &flowPicture{Requests: requests, Denied: denied}
	width := func(n int64) float64 {
		w := flowMaxWidth * float64(n) / float64(requests)
		return max(w, flowMinWidth)
	}
	var shown int64
	for _, h := range hosts {
		node := flowNode{Label: flowLabel(h.Key, 24), Sub: h.Requests, Mono: true, Href: "/log?show=all&client=" + url.QueryEscape(h.Key)}
		if c, ok := clients[h.Key]; ok {
			node.Href = "/clients/" + strconv.FormatInt(c.ID, 10)
			if c.DisplayName() != c.Address {
				node.Label, node.Mono = flowLabel(c.DisplayName(), 24), false
			}
		}
		shown += h.Requests
		p.Hosts = append(p.Hosts, node)
	}
	if rest := requests - shown; rest > 0 {
		p.Hosts = append(p.Hosts, flowNode{Sub: rest, More: true, Href: "/stats"})
	}
	var passed int64
	for _, t := range targets {
		allowed := t.Requests - t.Denied
		if allowed <= 0 {
			continue
		}
		passed += allowed
		p.Targets = append(p.Targets, flowNode{Label: flowLabel(t.Key, 26), Sub: allowed, Mono: true, Href: "/log?show=all&q=" + url.QueryEscape(t.Key)})
	}
	if rest := requests - denied - passed; rest > 0 {
		p.Targets = append(p.Targets, flowNode{Sub: rest, More: true, Href: "/stats"})
	}

	// At least three rows, so that the gate fits beside them.
	rows := max(len(p.Hosts), len(p.Targets)+1, 3)
	p.Height = flowTop*2 + rows*flowRowStep - (flowRowStep - flowNodeH)
	p.GateH = 96
	p.GateY = (p.Height - p.GateH) / 2
	p.GateMid = p.GateY + p.GateH/2
	place(p.Hosts, width, p.GateY, p.GateH)
	place(p.Targets, width, p.GateY, p.GateH)
	if denied > 0 {
		p.DeniedW = width(denied)
		p.DeniedY = flowTop + len(p.Targets)*flowRowStep
		p.DeniedMid = float64(p.GateY+p.GateH) - p.DeniedW/2 - 2
		p.DeniedRow = p.DeniedY + flowNodeH/2
		p.DeniedLY, p.DeniedSY = p.DeniedY+19, p.DeniedY+35
	}
	return p
}

// place sets the boxes of one side one under the other and spreads the
// strands over the height of the gate in the same order.
func place(nodes []flowNode, width func(int64) float64, gateY, gateH int) {
	var total float64
	for i := range nodes {
		nodes[i].Width = width(nodes[i].Sub)
		total += nodes[i].Width
	}
	y := float64(gateY) + (float64(gateH)-total)/2
	for i := range nodes {
		nodes[i].Y = flowTop + i*flowRowStep
		nodes[i].Mid = nodes[i].Y + flowNodeH/2
		nodes[i].LabelY, nodes[i].SubY = nodes[i].Y+19, nodes[i].Y+35
		nodes[i].GateY = y + nodes[i].Width/2
		y += nodes[i].Width
	}
}
