package web

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/notify"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// The overview is the start page: indicators that point at problems or
// compromised hosts, the open tasks, the newest blocks and the state of
// groups and lists. Everything else is on the statistics page.

const (
	// overviewItems is the length of each task list on the overview.
	overviewItems = 8
	// certCacheAge is how long the overview reuses the certificate status.
	certCacheAge = time.Hour
)

// kpis are the key figures of the last 24 hours.
type kpis struct {
	Requests      int64
	Denied        int64
	DeniedPercent float64
	ActiveHosts   int
	Exceptions    int
	Ignored       int
	IgnoredHits   int64
}

// newHost is a host that is in no group yet.
type newHost struct {
	store.Client
}

// certWarning is set when the TLS certificate needs attention.
type certWarning struct {
	Missing   bool
	Expired   bool
	NoAddress bool // the proxy port has no address, as ssl-bump needs
	NotAfter  time.Time
	Days      int
}

type overviewPage struct {
	KPI        kpis
	Indicators []anomaly.Indicator
	Tiles      []anomalyTile
	Alerts     int
	// Handled are the acknowledged and muted hosts of all indicators; the
	// overview lists them collapsed, below the open findings.
	Handled []anomalyHost
	// AlertHosts counts the distinct flagged hosts, Tasks the open tasks.
	// State is "alert", "tasks" or "calm"; Headline says it in words.
	AlertHosts  int
	Tasks       int
	State       string
	Headline    string
	NewHosts    []newHost
	NewHostsAll int
	Groups      []store.Group
	Undecided   []undecided
	OpenAll     int
	Expiring    []store.Rule
	TTLs        []ttlChoice
	Cert        *certWarning
	MailFailure *notify.Failure
	Blocks      []logRow
	MaxRows     int
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	data, err := s.loadOverview(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	translator := s.renderer.translator(r)
	data.Tiles = anomalyTiles(translator, data.Indicators)
	for _, tile := range data.Tiles {
		data.Handled = append(data.Handled, tile.Handled...)
	}
	data.State, data.Headline = overviewState(translator, data.AlertHosts, data.Tasks)
	s.renderer.render(w, r, http.StatusOK, "overview", "nav.overview", data)
}

func (s *Server) loadOverview(ctx context.Context) (overviewPage, error) {
	q := s.store.Q()
	now := s.now()
	data := overviewPage{TTLs: s.ttlChoices(), MaxRows: overviewItems}
	clients, err := q.ListClients(ctx)
	if err != nil {
		return data, err
	}
	members, err := q.Memberships(ctx)
	if err != nil {
		return data, err
	}
	index, err := s.loadIgnoreIndex(ctx)
	if err != nil {
		return data, err
	}
	if err := s.loadKPIs(ctx, &data, clients, index, now); err != nil {
		return data, err
	}
	if data.Indicators, err = anomaly.Evaluate(ctx, q, s.live.Values().Anomalies, now, s.renderer.location(),
		clients, members, index.entries); err != nil {
		return data, err
	}
	flagged := map[string]struct{}{}
	for _, indicator := range data.Indicators {
		if indicator.Alert() {
			data.Alerts++
		}
		for _, host := range indicator.Hosts {
			flagged[host.Address] = struct{}{}
		}
	}
	data.AlertHosts = len(flagged)
	if data.Groups, err = q.ListGroups(ctx); err != nil {
		return data, err
	}
	for _, client := range clients {
		if len(members[client.ID]) == 0 {
			data.NewHostsAll++
			data.NewHosts = append(data.NewHosts, newHost{Client: client})
		}
	}
	sort.SliceStable(data.NewHosts, func(a, b int) bool {
		return data.NewHosts[a].CreatedAt.After(data.NewHosts[b].CreatedAt)
	})
	if len(data.NewHosts) > overviewItems {
		data.NewHosts = data.NewHosts[:overviewItems]
	}
	open, _, err := s.loadUndecided(ctx, "")
	if err != nil {
		return data, err
	}
	data.OpenAll = len(open)
	if len(open) > overviewItems {
		open = open[:overviewItems]
	}
	data.Undecided = open
	if data.Expiring, err = q.ExpiringRules(ctx, now, now.Add(expiringWithin)); err != nil {
		return data, err
	}
	data.Cert = s.certWarning(ctx, now)
	data.Tasks = data.NewHostsAll + data.OpenAll + len(data.Expiring)
	if data.Cert != nil {
		data.Tasks++
	}
	if s.notifier != nil && s.live.Values().Notify.Enabled {
		if data.MailFailure, err = s.notifier.LastFailure(ctx); err != nil {
			return data, err
		}
		if data.MailFailure != nil {
			data.Tasks++
		}
	}
	if err := s.loadBlocks(ctx, &data, index); err != nil {
		return data, err
	}
	return data, nil
}

func (s *Server) loadKPIs(ctx context.Context, data *overviewPage, clients []store.Client, index ignoreIndex, now time.Time) error {
	q := s.store.Q()
	since := now.Add(-anomaly.Window)
	totals, err := q.Totals(ctx, since, now.Add(time.Hour))
	if err != nil {
		return err
	}
	data.KPI.Requests, data.KPI.Denied = totals.Requests, totals.Denied
	data.KPI.DeniedPercent = percent(totals.Denied, totals.Requests)
	for _, client := range clients {
		if !client.LastSeenAt.Before(since) {
			data.KPI.ActiveHosts++
		}
	}
	byClient, byGroup, err := q.RuleCountsByTarget(ctx, now)
	if err != nil {
		return err
	}
	for _, count := range byClient {
		data.KPI.Exceptions += count
	}
	for _, count := range byGroup {
		data.KPI.Exceptions += count
	}
	data.KPI.Ignored = len(index.entries)
	hits, err := q.IgnoredHits(ctx, index.entries, index.members, index.clients, since)
	if err != nil {
		return err
	}
	for _, count := range hits {
		data.KPI.IgnoredHits += count
	}
	return nil
}

// certWarning returns a warning when TLS inspection is switched on but
// cannot take effect, or when the certificate of the selected mode expires
// soon. Helper failures are logged and shown as a missing certificate.
func (s *Server) certWarning(ctx context.Context, now time.Time) *certWarning {
	if !s.tlsState().Enabled || s.certs == nil {
		return nil
	}
	if _, err := s.certs.CachedOrFetch(ctx, certCacheAge, now); err != nil {
		s.logger.Warn("reading the certificate status failed", "error", err)
		return &certWarning{Missing: true}
	}
	state := s.tlsState()
	if !state.ListenOK {
		return &certWarning{NoAddress: true}
	}
	return warningFor(state.Cert, now, s.live.Values().Anomalies.Certificate.WarnDays)
}

func warningFor(status tlscert.ModeStatus, now time.Time, warnDays int) *certWarning {
	if !status.Usable() || status.Cert == nil {
		if status.Cert != nil && now.After(status.Cert.NotAfter) {
			return &certWarning{Expired: true, NotAfter: status.Cert.NotAfter}
		}
		return &certWarning{Missing: true}
	}
	if !status.ExpiresWithin(now, time.Duration(warnDays)*24*time.Hour) {
		return nil
	}
	days := int(status.Cert.NotAfter.Sub(now) / (24 * time.Hour))
	return &certWarning{NotAfter: status.Cert.NotAfter, Days: days}
}

// loadBlocks fills the newest blocked requests that are not ignored.
func (s *Server) loadBlocks(ctx context.Context, data *overviewPage, index ignoreIndex) error {
	entries, err := s.store.Q().RecentDenied(ctx, overviewItems*4)
	if err != nil {
		return err
	}
	views, err := s.enrich(ctx, entries)
	if err != nil {
		return err
	}
	for _, view := range views {
		if index.covers(view.LogEntry) {
			continue
		}
		data.Blocks = append(data.Blocks, s.newLogRow(view, "/"))
		if len(data.Blocks) == overviewItems {
			break
		}
	}
	return nil
}

// handleGroupTogglePreset assigns a list to a group or takes it away; the
// list comes from the form.
func (s *Server) handleGroupTogglePreset(w http.ResponseWriter, r *http.Request) {
	groupID, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.togglePreset(w, r, store.GroupTarget(groupID), backTo(r, "/groups/"+strconv.FormatInt(groupID, 10)),
		func(q store.Queries) error {
			_, err := q.GroupByID(r.Context(), groupID)
			return err
		}, fmt.Sprintf("group=%d", groupID))
}

// togglePreset sets one assignment of target. The list is the path value
// "preset" or, without it, the form field preset_id; assign=1 assigns it.
// exists checks the target.
func (s *Server) togglePreset(w http.ResponseWriter, r *http.Request, target store.Target, back string,
	exists func(store.Queries) error, subject string) {
	presetID, ok := pathID(r, "preset")
	if !ok {
		var err error
		if presetID, err = formID(r, "preset_id"); err != nil {
			s.fail(w, r, back, err)
			return
		}
	}
	assign := r.PostFormValue("assign") == "1"
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		if err := exists(q); err != nil {
			return err
		}
		if _, err := q.PresetByID(ctx, presetID); err != nil {
			return err
		}
		if err := q.SetAssignment(ctx, target, presetID, assign, currentUser(r).Username, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "assignment.set", fmt.Sprintf("%s preset=%d assigned=%t", subject, presetID, assign))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}

// handleExtendRule gives an expiring rule a new lifetime.
func (s *Server) handleExtendRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/")
	now := s.now()
	expires, err := s.parseExpiry(r, now)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		existing, err := q.RuleByID(ctx, id)
		if err != nil {
			return err
		}
		if err := q.SetRuleExpiry(ctx, id, expires); err != nil {
			return err
		}
		lifetime := "permanent"
		if !expires.IsZero() {
			lifetime = "until " + expires.UTC().Format(time.RFC3339)
		}
		return s.audit(ctx, q, r, "rule.extend", "rule="+strconv.FormatInt(existing.ID, 10)+" "+lifetime)
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "extended")
}

// anomalyTile is an indicator prepared for display.
type anomalyTile struct {
	Key     string
	Enabled bool
	Alert   bool
	Hosts   []anomalyHost
	Handled []anomalyHost // acknowledged or muted
}

type anomalyHost struct {
	Indicator string
	Name      string
	Address   string
	ClientID  int64
	Text      string
	Reaction  store.AnomalyReaction // set for handled hosts
	// Blocks is set when the indicator counts blocked requests, so that
	// the host's open blocks are worth a look.
	Blocks bool
}

// anomalyContext is one flagged host with the page, for the template that
// lists it with its reactions.
type anomalyContext struct {
	Page Page
	Host anomalyHost
}

// blockIndicators count blocked requests; their findings link to the
// host's open blocks.
var blockIndicators = []string{anomaly.BlockSpike, anomaly.FanOut, anomaly.IPTargets, anomaly.DeniedPorts}

// overviewState sums up the overview in one sentence: flagged hosts first,
// then open tasks.
func overviewState(translator i18n.Translator, hosts, tasks int) (string, string) {
	plural := func(n int, one, many string) string {
		if n == 1 {
			return translator.T(one)
		}
		return translator.T(many, n)
	}
	switch {
	case hosts > 0 && tasks > 0:
		return "alert", translator.T("overview.state.both",
			plural(hosts, "overview.state.hosts_one", "overview.state.hosts"),
			plural(tasks, "overview.state.tasks_one", "overview.state.tasks"))
	case hosts > 0:
		return "alert", plural(hosts, "overview.state.hosts_one", "overview.state.hosts")
	case tasks > 0:
		return "tasks", translator.T("overview.state.quiet", plural(tasks, "overview.state.tasks_one", "overview.state.tasks"))
	}
	return "calm", translator.T("overview.state.calm")
}

// maxTileHosts limits the hosts listed in one tile.
const maxTileHosts = 10

func anomalyTiles(translator i18n.Translator, indicators []anomaly.Indicator) []anomalyTile {
	tiles := make([]anomalyTile, 0, len(indicators))
	for _, indicator := range indicators {
		tile := anomalyTile{Key: indicator.Key, Enabled: indicator.Enabled, Alert: indicator.Alert(),
			Hosts: tileHosts(translator, indicator.Key, indicator.Hosts), Handled: tileHosts(translator, indicator.Key, indicator.Handled)}
		tiles = append(tiles, tile)
	}
	return tiles
}

// tileHosts describes at most maxTileHosts hosts of one indicator.
func tileHosts(translator i18n.Translator, key string, hosts []anomaly.Host) []anomalyHost {
	var result []anomalyHost
	for index, host := range hosts {
		if index == maxTileHosts {
			break
		}
		result = append(result, anomalyHost{Indicator: key, Name: host.Name, Address: host.Address, ClientID: host.ClientID,
			Text: anomaly.Describe(translator, key, host.Detail), Reaction: host.Reaction,
			Blocks: slices.Contains(blockIndicators, key)})
	}
	return result
}
