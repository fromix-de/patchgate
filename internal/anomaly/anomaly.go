// Package anomaly computes the indicators on the overview page that point
// at problems or compromised hosts. Every indicator compares a host with
// its own past or with the policy; the thresholds come from the settings.
//
// Compute is pure; Load reads its input from the store.
package anomaly

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// Indicator keys, also used as i18n keys (anomaly.<key>.*).
const (
	BlockSpike  = "block_spike"
	FanOut      = "fan_out"
	IPTargets   = "ip_destinations"
	UnusualHour = "unusual_hour"
	DeniedPorts = "denied_ports"
	SilentHosts = "silent_hosts"
)

// Keys lists the indicators in the order of the overview.
var Keys = []string{BlockSpike, FanOut, IPTargets, UnusualHour, DeniedPorts, SilentHosts}

// Window is the period the indicators look at.
const Window = 24 * time.Hour

// minBaselineDays is the number of days with activity a host needs before
// "unusual hour" judges it; new hosts have no habits yet.
const minBaselineDays = 3

// Host is a flagged host with the value that triggered the indicator.
type Host struct {
	Address  string
	Name     string
	ClientID int64
	// Value is a number for sorting; Detail explains it (destinations,
	// hours, ...).
	Value  float64
	Detail []string
	// Reaction is the acknowledgement or muting of a handled host.
	Reaction store.AnomalyReaction
}

// Indicator is the result of one check. Hosts are the open findings,
// Handled the acknowledged or muted ones (see Apply).
type Indicator struct {
	Key     string
	Enabled bool
	Hosts   []Host
	Handled []Host
}

// Alert reports whether at least one host is flagged and not handled.
func (i Indicator) Alert() bool { return len(i.Hosts) > 0 }

// Input is the data the indicators need.
type Input struct {
	Now      time.Time
	Location *time.Location
	Clients  []store.Client
	// Members maps client ids to their group ids.
	Members map[int64][]int64
	Ignored []store.Ignored
	Ports   []store.Port
	// DeniedHosts are the denied requests per hour, client and host since
	// Now minus Window minus the longest baseline.
	DeniedHosts []store.HostHour
	// RecentHosts is all traffic per hour, client and host in the window.
	RecentHosts []store.HostHour
	// ClientHours are the hourly totals per client since Now minus Window
	// minus the unusual-hour baseline.
	ClientHours []store.ClientHour
	// DeniedConnects are the denied CONNECT requests in the window.
	DeniedConnects []store.ConnectCount
}

// BaselineDays returns how many days before the window the input must
// cover.
func BaselineDays(cfg settings.Anomalies) int {
	return max(cfg.BlockSpike.BaselineDays, cfg.UnusualHour.BaselineDays)
}

// Compute evaluates all indicators.
func Compute(in Input, cfg settings.Anomalies) []Indicator {
	c := newCalc(in, cfg)
	return []Indicator{
		{Key: BlockSpike, Enabled: cfg.BlockSpike.Enabled, Hosts: when(cfg.BlockSpike.Enabled, c.blockSpike)},
		{Key: FanOut, Enabled: cfg.FanOut.Enabled, Hosts: when(cfg.FanOut.Enabled, c.fanOut)},
		{Key: IPTargets, Enabled: cfg.IPTargets.Enabled, Hosts: when(cfg.IPTargets.Enabled, c.ipTargets)},
		{Key: UnusualHour, Enabled: cfg.UnusualHour.Enabled, Hosts: when(cfg.UnusualHour.Enabled, c.unusualHour)},
		{Key: DeniedPorts, Enabled: cfg.DeniedPorts.Enabled, Hosts: when(cfg.DeniedPorts.Enabled, c.deniedPorts)},
		{Key: SilentHosts, Enabled: cfg.SilentHosts.Enabled, Hosts: when(cfg.SilentHosts.Enabled, c.silentHosts)},
	}
}

func when(enabled bool, compute func() []Host) []Host {
	if !enabled {
		return nil
	}
	return compute()
}

type calc struct {
	in          Input
	cfg         settings.Anomalies
	windowStart time.Time
	clients     map[string]store.Client
}

func newCalc(in Input, cfg settings.Anomalies) *calc {
	if in.Location == nil {
		in.Location = time.Local
	}
	clients := make(map[string]store.Client, len(in.Clients))
	for _, client := range in.Clients {
		clients[client.Address] = client
	}
	return &calc{in: in, cfg: cfg, windowStart: hourStart(in.Now.Add(-Window)), clients: clients}
}

// hourStart truncates to the full hour in UTC, like the statistics.
func hourStart(t time.Time) time.Time {
	return time.Unix(t.Unix()-t.Unix()%3600, 0)
}

func (c *calc) inWindow(t time.Time) bool { return !t.Before(c.windowStart) }

// ignored reports whether an ignore entry covers the request and ignored
// requests are not counted.
func (c *calc) ignored(address, host string) bool {
	if c.cfg.CountIgnored {
		return false
	}
	client := c.clients[address]
	for _, entry := range c.in.Ignored {
		if entry.Matches(client.ID, c.in.Members[client.ID], host) {
			return true
		}
	}
	return false
}

func (c *calc) host(address string, value float64, detail ...string) Host {
	host := Host{Address: address, Name: address, Value: value, Detail: detail}
	if client, ok := c.clients[address]; ok {
		host.ClientID, host.Name = client.ID, client.DisplayName()
	}
	return host
}

func sorted(hosts []Host) []Host {
	sort.SliceStable(hosts, func(i, j int) bool {
		if hosts[i].Value != hosts[j].Value {
			return hosts[i].Value > hosts[j].Value
		}
		return hosts[i].Name < hosts[j].Name
	})
	return hosts
}

// blockSpike: denied requests in the window against the daily average of
// the baseline days before it.
func (c *calc) blockSpike() []Host {
	baselineStart := c.windowStart.AddDate(0, 0, -c.cfg.BlockSpike.BaselineDays)
	recent, baseline := map[string]int64{}, map[string]int64{}
	for _, row := range c.in.DeniedHosts {
		if row.Hour.Before(baselineStart) || c.ignored(row.ClientIP, row.Host) {
			continue
		}
		if c.inWindow(row.Hour) {
			recent[row.ClientIP] += row.Requests
		} else {
			baseline[row.ClientIP] += row.Requests
		}
	}
	var hosts []Host
	for address, count := range recent {
		average := float64(baseline[address]) / float64(c.cfg.BlockSpike.BaselineDays)
		if count < int64(c.cfg.BlockSpike.MinBlocks) || float64(count) <= c.cfg.BlockSpike.Factor*average {
			continue
		}
		hosts = append(hosts, c.host(address, float64(count), strconv.FormatInt(count, 10), formatAverage(average)))
	}
	return sorted(hosts)
}

func formatAverage(value float64) string {
	return strconv.FormatFloat(value, 'f', 1, 64)
}

// fanOut: the most different denied destinations of a host in one hour.
func (c *calc) fanOut() []Host {
	type key struct {
		hour    int64
		address string
	}
	destinations := map[key]map[string]struct{}{}
	for _, row := range c.in.DeniedHosts {
		if !c.inWindow(row.Hour) || c.ignored(row.ClientIP, row.Host) {
			continue
		}
		k := key{row.Hour.Unix(), row.ClientIP}
		if destinations[k] == nil {
			destinations[k] = map[string]struct{}{}
		}
		destinations[k][row.Host] = struct{}{}
	}
	most := map[string]int{}
	for k, set := range destinations {
		most[k.address] = max(most[k.address], len(set))
	}
	var hosts []Host
	for address, count := range most {
		if count > c.cfg.FanOut.Destinations {
			hosts = append(hosts, c.host(address, float64(count), strconv.Itoa(count)))
		}
	}
	return sorted(hosts)
}

// ipTargets: requests to IP addresses instead of names.
func (c *calc) ipTargets() []Host {
	counts := map[string]int64{}
	targets := map[string]map[string]struct{}{}
	for _, row := range c.in.RecentHosts {
		if !c.inWindow(row.Hour) || !IsIPLiteral(row.Host) || c.ignored(row.ClientIP, row.Host) {
			continue
		}
		counts[row.ClientIP] += row.Requests
		if targets[row.ClientIP] == nil {
			targets[row.ClientIP] = map[string]struct{}{}
		}
		targets[row.ClientIP][row.Host] = struct{}{}
	}
	var hosts []Host
	for address, count := range counts {
		if count < int64(c.cfg.IPTargets.MinRequests) {
			continue
		}
		hosts = append(hosts, c.host(address, float64(count), append([]string{strconv.FormatInt(count, 10)}, keys(targets[address])...)...))
	}
	return sorted(hosts)
}

// IsIPLiteral reports whether host is an IP address.
func IsIPLiteral(host string) bool {
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}

func keys(set map[string]struct{}) []string {
	result := make([]string, 0, len(set))
	for key := range set {
		result = append(result, key)
	}
	sort.Strings(result)
	if len(result) > 3 {
		result = result[:3]
	}
	return result
}

// unusualHour: activity in an hour of the day the host never used in the
// baseline. Hosts with fewer than minBaselineDays active days are skipped.
func (c *calc) unusualHour() []Host {
	location := c.in.Location
	baselineStart := c.windowStart.AddDate(0, 0, -c.cfg.UnusualHour.BaselineDays)
	habits := map[string]map[int]bool{}
	days := map[string]map[string]bool{}
	type flagged struct {
		hour     time.Time
		requests int64
	}
	recent := map[string][]flagged{}
	for _, row := range c.in.ClientHours {
		local := row.Hour.In(location)
		switch {
		case row.Hour.Before(baselineStart):
		case c.inWindow(row.Hour):
			if row.Requests >= int64(c.cfg.UnusualHour.MinRequests) {
				recent[row.ClientIP] = append(recent[row.ClientIP], flagged{row.Hour, row.Requests})
			}
		default:
			if habits[row.ClientIP] == nil {
				habits[row.ClientIP], days[row.ClientIP] = map[int]bool{}, map[string]bool{}
			}
			habits[row.ClientIP][local.Hour()] = true
			days[row.ClientIP][local.Format("2006-01-02")] = true
		}
	}
	var hosts []Host
	for address, hours := range recent {
		if len(days[address]) < minBaselineDays {
			continue
		}
		var detail []string
		var total int64
		sort.Slice(hours, func(i, j int) bool { return hours[i].hour.Before(hours[j].hour) })
		for _, hour := range hours {
			local := hour.hour.In(location)
			if habits[address][local.Hour()] {
				continue
			}
			detail = append(detail, local.Format("15:04")+"–"+local.Add(time.Hour).Format("15:04"))
			total += hour.requests
		}
		if len(detail) > 0 {
			hosts = append(hosts, c.host(address, float64(total), detail...))
		}
	}
	return sorted(hosts)
}

// deniedPorts: CONNECT requests to ports that are not in the port table.
func (c *calc) deniedPorts() []Host {
	allowed := map[int]bool{}
	for _, port := range c.in.Ports {
		allowed[port.Port] = true
	}
	counts := map[string]int64{}
	targets := map[string]map[string]struct{}{}
	for _, row := range c.in.DeniedConnects {
		port, ok := authorityPort(row.Authority)
		if !ok || allowed[port] || c.ignored(row.ClientIP, row.Host) {
			continue
		}
		counts[row.ClientIP] += row.Requests
		if targets[row.ClientIP] == nil {
			targets[row.ClientIP] = map[string]struct{}{}
		}
		targets[row.ClientIP][row.Authority] = struct{}{}
	}
	var hosts []Host
	for address, count := range counts {
		if count >= int64(c.cfg.DeniedPorts.MinRequests) {
			hosts = append(hosts, c.host(address, float64(count), append([]string{strconv.FormatInt(count, 10)}, keys(targets[address])...)...))
		}
	}
	return sorted(hosts)
}

// authorityPort returns the port of "host:port" or "[v6]:port".
func authorityPort(authority string) (int, bool) {
	index := strings.LastIndexByte(authority, ':')
	if index < 0 {
		return 0, false
	}
	port, err := strconv.Atoi(authority[index+1:])
	return port, err == nil && port > 0 && port < 65536
}

// silentHosts: hosts in a group that sent no request for some days.
func (c *calc) silentHosts() []Host {
	limit := c.in.Now.AddDate(0, 0, -c.cfg.SilentHosts.Days)
	var hosts []Host
	for _, client := range c.in.Clients {
		if len(c.in.Members[client.ID]) == 0 {
			continue
		}
		last := client.LastSeenAt
		if last.IsZero() {
			last = client.CreatedAt
		}
		if last.After(limit) {
			continue
		}
		days := int(c.in.Now.Sub(last) / (24 * time.Hour))
		host := c.host(client.Address, float64(days), strconv.Itoa(days))
		hosts = append(hosts, host)
	}
	return sorted(hosts)
}
