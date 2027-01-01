package report

import (
	"sort"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/pdf"
	core "github.com/fromix-de/libgate/report"
	"github.com/fromix-de/libgate/systemdoc"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// Colours of the light theme of the web interface (internal/web/static/theme.css).
var (
	colorMuted   = pdf.Hex("#545962")
	colorSurface = pdf.Hex("#FFFFFF")
	colorTLS     = pdf.Hex("#7A5678")
	colorTLSSoft = pdf.Hex("#F4EEF3")
	colorDeny    = pdf.Hex("#A8532E")

	// Palette holds the colours of all PDF reports.
	Palette = core.Palette{
		Text:         pdf.Hex("#2E3440"),
		Muted:        colorMuted,
		Line:         pdf.Hex("#E2E3E4"),
		LineStrong:   pdf.Hex("#C4C6CA"),
		TableHead:    pdf.Hex("#F3F4F5"),
		Accent:       pdf.Hex("#36718E"),
		AccentStrong: pdf.Hex("#28495B"),
		AccentSoft:   pdf.Hex("#EBF6FB"),
	}
)

// Write adds the approved state to the chapter on the function of the
// product.
func Write(w *systemdoc.Writer, report Report) {
	r := renderer{Writer: w, report: report}
	w.Approved(report.LastChange, systemdoc.Figure{Name: "hosts", Value: len(report.Hosts)}, systemdoc.Figure{Name: "groups", Value: report.GroupCount},
		systemdoc.Figure{Name: "presets", Value: len(report.Presets)}, systemdoc.Figure{Name: "rules", Value: report.RuleCount})
	r.presets()
	w.Networks(report.Networks, report.GroupNames)
	r.hosts()
	r.framework()
}

type renderer struct {
	*systemdoc.Writer
	report Report
}

func (r renderer) presets() {
	r.Topic(r.T.T("report.presets"), r.T.T("report.presets_intro"))
	if len(r.report.Presets) == 0 {
		r.Text(r.T.T("report.presets_none"))
		return
	}
	for _, preset := range r.report.Presets {
		r.Item(preset.Name, "")
		pairs := [][2]string{}
		if preset.Description != "" {
			pairs = append(pairs, [2]string{r.T.T("report.description"), preset.Description})
		}
		pairs = append(pairs,
			[2]string{r.T.T("report.used_by"), r.uses(preset.UsedBy)},
			[2]string{r.T.T("report.tls"), r.presetTLS(preset.TLSMode)})
		r.Details(pairs)
		r.Space(6)
		table := r.destinations()
		for _, entry := range preset.Entries {
			table.Rows = append(table.Rows, r.destination(entry.Kind, entry.Value, entry.Note))
		}
		r.Table(table)
	}
}

// destinations is the empty table of the destinations of a list.
func (r renderer) destinations() pdf.Table {
	return r.Columns(systemdoc.Share{Name: "destination", Width: 0.42}, systemdoc.Share{Name: "kind", Width: 0.2},
		systemdoc.Share{Name: "note", Width: 0.38})
}

func (r renderer) destination(kind rule.Kind, value, note string) []pdf.Cell {
	return []pdf.Cell{
		systemdoc.Mono(value),
		r.Muted(r.T.T("kind." + string(kind))),
		r.Muted(note),
	}
}

func (r renderer) uses(uses []Use) string {
	parts := make([]string, 0, len(uses))
	for _, use := range uses {
		if use.IsGroup {
			parts = append(parts, r.T.T("report.use_group", use.Name, use.Members))
		} else {
			parts = append(parts, r.T.T("report.use_host", use.Name))
		}
	}
	return strings.Join(parts, "\n")
}

func (r renderer) presetTLS(mode store.TLSMode) string {
	switch mode {
	case store.TLSBump:
		return r.T.T("report.tls.always")
	case store.TLSSplice:
		return r.T.T("report.tls.never")
	default:
		return r.T.T("report.tls.default")
	}
}

func (r renderer) hosts() {
	r.Topic(r.T.T("report.hosts"), r.T.T("report.hosts_intro"))
	for _, host := range r.report.Hosts {
		detail := ""
		if host.Name != host.Address {
			detail = host.Address
		}
		r.Item(host.Name, detail)
		groups := strings.Join(host.Groups, ", ")
		if groups == "" {
			groups = r.T.T("report.no_groups")
		}
		pairs := [][2]string{}
		if host.PTR != "" && host.PTR != host.Name {
			pairs = append(pairs, [2]string{r.T.T("report.ptr"), host.PTR})
		}
		pairs = append(pairs, [2]string{r.T.T("report.groups"), groups}, [2]string{r.T.T("report.tls"), r.hostTLS(host)})
		r.Details(pairs)
		r.Space(6)
		if len(host.Destinations) == 0 {
			r.Paragraph(r.T.T("report.no_destinations"), pdf.Bold, core.TextSize, colorDeny)
			continue
		}
		for _, group := range r.bySource(host.Destinations) {
			r.Subheading(group.label)
			r.Table(r.destinationTable(group.destinations))
		}
	}
}

// sourceGroup holds the destinations of a host that share their sources.
type sourceGroup struct {
	label        string
	rank         int
	destinations []Destination
}

// bySource groups destinations by their sources, so that each source is
// named once instead of in every row: rules of the host first, then rules
// of groups, then allow lists.
func (r renderer) bySource(destinations []Destination) []sourceGroup {
	var groups []sourceGroup
	index := map[string]int{}
	for _, destination := range destinations {
		label := r.sourceLabel(destination.Sources)
		i, ok := index[label]
		if !ok {
			i = len(groups)
			index[label] = i
			groups = append(groups, sourceGroup{label: label, rank: sourceRank(destination.Sources)})
		}
		groups[i].destinations = append(groups[i].destinations, destination)
	}
	sort.SliceStable(groups, func(a, b int) bool {
		if groups[a].rank != groups[b].rank {
			return groups[a].rank < groups[b].rank
		}
		return groups[a].label < groups[b].label
	})
	return groups
}

// sourceRank orders sources: rules of the host, rules of a group, allow lists.
func sourceRank(sources []Source) int {
	rank := 2
	for _, source := range sources {
		switch source.Kind {
		case SourceHost:
			rank = 0
		case SourceGroup:
			rank = min(rank, 1)
		}
	}
	return rank
}

func (r renderer) hostTLS(host Host) string {
	switch host.TLSMode {
	case store.TLSBump:
		return r.T.T("report.host_tls.always")
	case store.TLSSplice:
		return r.T.T("report.host_tls.never")
	}
	if len(host.TLSViaGroups) > 0 {
		return r.T.T("report.host_tls.group", strings.Join(host.TLSViaGroups, ", "))
	}
	return r.T.T("report.host_tls.none")
}

func (r renderer) destinationTable(destinations []Destination) pdf.Table {
	table := r.Columns(systemdoc.Share{Name: "destination", Width: 0.39}, systemdoc.Share{Name: "kind", Width: 0.2}, systemdoc.Share{Name: "port", Width: 0.1},
		systemdoc.Share{Name: "valid", Width: 0.17}, systemdoc.Share{Name: "tls", Width: 0.14})
	for _, destination := range destinations {
		port := r.Muted("–")
		if destination.Override.Port > 0 {
			port = systemdoc.Mono(strconv.Itoa(destination.Override.Port) + " " + destination.Override.Protocol)
		}
		table.Rows = append(table.Rows, []pdf.Cell{
			systemdoc.Mono(destination.Value),
			r.Muted(r.T.T("kind." + string(destination.Kind))),
			port,
			r.Valid(destination.ExpiresAt),
			r.destinationTLS(destination.TLS),
		})
	}
	return table
}

// sourceLabel names the sources of a destination, joined by "+" when a
// destination is allowed more than once.
func (r renderer) sourceLabel(sources []Source) string {
	parts := make([]string, 0, len(sources))
	for _, source := range sources {
		switch {
		case source.Kind == SourceHost:
			parts = append(parts, r.T.T("report.source.host"))
		case source.Kind == SourceGroup:
			parts = append(parts, r.T.T("report.source.group", source.Group))
		case source.Group != "":
			parts = append(parts, r.T.T("report.source.preset_group", source.Preset, source.Group))
		default:
			parts = append(parts, r.T.T("report.source.preset", source.Preset))
		}
	}
	return strings.Join(parts, " + ")
}

// destinationTLS shows explicit markings as badges, like the web interface;
// "as host" stays plain text.
func (r renderer) destinationTLS(marking string) pdf.Cell {
	switch marking {
	case TLSAlways:
		return pdf.Cell{Text: r.T.T("report.tls.always"), Badge: &pdf.Badge{Stroke: colorTLS, Fill: colorTLSSoft}}
	case TLSNever:
		return pdf.Cell{Text: r.T.T("report.tls.never"), Badge: &pdf.Badge{Stroke: colorMuted, Fill: colorSurface}}
	default:
		return r.Muted(r.T.T("report.tls.default"))
	}
}

func (r renderer) framework() {
	r.Topic(r.T.T("report.framework"), r.T.T("report.framework_intro"))
	r.Item(r.T.T("report.ports"), "")
	if len(r.report.Ports) == 0 {
		r.Text(r.T.T("report.ports_none"))
	} else {
		ports := r.Columns(systemdoc.Share{Name: "port", Width: 0.15}, systemdoc.Share{Name: "protocol", Width: 0.2},
			systemdoc.Share{Name: "note", Width: 0.65})
		for _, port := range r.report.Ports {
			ports.Rows = append(ports.Rows, []pdf.Cell{
				systemdoc.Mono(strconv.Itoa(port.Port)),
				{Text: port.Protocol},
				r.Muted(port.Note),
			})
		}
		r.Table(ports)
	}
	r.Item(r.T.T("report.tls_exceptions"), "")
	if len(r.report.TLSExceptions) == 0 {
		r.Text(r.T.T("report.tls_exceptions_none"))
		return
	}
	exceptions := r.destinations()
	for _, exception := range r.report.TLSExceptions {
		exceptions.Rows = append(exceptions.Rows, r.destination(exception.Kind, exception.Value, exception.Note))
	}
	r.Table(exceptions)
}
