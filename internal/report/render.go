package report

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/pdf"
	"github.com/fromix-de/patchgate/internal/store"
)

// Meta describes the system and the export.
type Meta struct {
	Product     string // product name from the configuration
	Version     string
	Hostname    string
	GeneratedBy string
	GeneratedAt time.Time
	Location    *time.Location
	TLSActive   bool // TLS inspection is effective
}

// Colours of the light theme of the web interface (internal/web/static/app.css).
var (
	colorText         = pdf.Hex("#2E3440")
	colorMuted        = pdf.Hex("#545962")
	colorLine         = pdf.Hex("#E2E3E4")
	colorLineStrong   = pdf.Hex("#C4C6CA")
	colorTableHead    = pdf.Hex("#F3F4F5")
	colorSurface      = pdf.Hex("#FFFFFF")
	colorAccent       = pdf.Hex("#36718E")
	colorAccentStrong = pdf.Hex("#28495B")
	colorAccentSoft   = pdf.Hex("#EBF6FB")
	colorTLS          = pdf.Hex("#7A5678")
	colorTLSSoft      = pdf.Hex("#F4EEF3")
	colorDeny         = pdf.Hex("#A8532E")
)

var theme = pdf.Theme{Text: colorText, Muted: colorMuted, Line: colorLine, LineStrong: colorLineStrong, TableHead: colorTableHead}

// Layout in points.
const (
	margin      = 50.0
	footerSpace = 48.0
	textSize    = 9.0
	tableSize   = 8.0
	labelWidth  = 110.0
	// keepAfterHeading is the space a heading needs below it on its page.
	keepAfterHeading = 70.0
	// keepAfterItem keeps the band of an allow list or host on the page of
	// its details and the first table rows.
	keepAfterItem = 140.0
)

// Render writes the report as PDF in the language of translator.
func Render(w io.Writer, report Report, meta Meta, translator i18n.Translator) error {
	r := renderer{report: report, meta: meta, t: translator}
	doc := pdf.New(pdf.Info{
		Title:    translator.T("report.title") + " " + meta.Hostname,
		Author:   meta.GeneratedBy,
		Producer: strings.TrimSpace(meta.Product + " " + meta.Version),
		Created:  meta.GeneratedAt,
	})
	flow := pdf.NewFlow(doc, theme, margin, footerSpace)
	r.cover(flow)
	r.presets(flow)
	r.hosts(flow)
	r.framework(flow)
	r.footers(doc)
	if _, err := doc.WriteTo(w); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}

type renderer struct {
	report Report
	meta   Meta
	t      i18n.Translator
}

func (r renderer) datetime(t time.Time) string {
	return t.In(r.meta.Location).Format("2006-01-02 15:04")
}

func (r renderer) cover(flow *pdf.Flow) {
	doc := flow.Doc()
	top := flow.Reserve(58, 0)
	doc.Text(flow.Left(), top+22, pdf.Bold, 22, colorText, r.t.T("report.title"))
	doc.Text(flow.Left(), top+42, pdf.Regular, 12, colorAccentStrong, r.meta.Hostname)
	doc.Line(flow.Left(), top+54, flow.Left()+flow.Width(), top+54, 1.2, colorAccent)
	flow.Space(14)
	r.figures(flow)
	flow.Space(16)
	asOf := r.t.T("report.as_of_none")
	if !r.report.LastChange.IsZero() {
		asOf = r.datetime(r.report.LastChange)
	}
	tls := r.t.T("report.tls_inactive")
	if r.meta.TLSActive {
		tls = r.t.T("report.tls_active")
	}
	flow.Pairs([][2]string{
		{r.t.T("report.system"), r.meta.Hostname},
		{r.t.T("report.software"), strings.TrimSpace(r.meta.Product + " " + r.meta.Version)},
		{r.t.T("report.created"), r.t.T("report.created_value", r.datetime(r.meta.GeneratedAt), r.meta.GeneratedBy)},
		{r.t.T("report.as_of"), asOf},
		{r.t.T("report.tls"), tls},
	}, labelWidth, textSize)
	flow.Space(10)
	flow.Paragraph(r.t.T("report.intro"), pdf.Regular, textSize-0.5, colorMuted)
}

// figures draws the scope as four boxes, like the key figures of the
// overview page.
func (r renderer) figures(flow *pdf.Flow) {
	figures := []struct {
		value int
		label string
	}{
		{len(r.report.Hosts), r.t.T("report.figure.hosts")},
		{r.report.GroupCount, r.t.T("report.figure.groups")},
		{len(r.report.Presets), r.t.T("report.figure.presets")},
		{r.report.RuleCount, r.t.T("report.figure.rules")},
	}
	const gap, height = 8.0, 48.0
	width := (flow.Width() - gap*float64(len(figures)-1)) / float64(len(figures))
	top := flow.Reserve(height, 0)
	doc := flow.Doc()
	for i, figure := range figures {
		x := flow.Left() + float64(i)*(width+gap)
		doc.RoundRect(x, top, width, height, 4, colorAccentSoft, nil)
		doc.Text(x+10, top+24, pdf.Bold, 18, colorAccentStrong, strconv.Itoa(figure.value))
		doc.Text(x+10, top+38, pdf.Regular, 8, colorMuted, figure.label)
	}
}

// section starts a numbered section with a rule in the accent colour.
func (r renderer) section(flow *pdf.Flow, title, intro string) {
	flow.Heading(title, 14, colorAccentStrong, keepAfterHeading)
	top := flow.Reserve(6, 0)
	flow.Doc().Line(flow.Left(), top+1, flow.Left()+flow.Width(), top+1, 1.2, colorAccent)
	flow.Paragraph(intro, pdf.Regular, textSize-0.5, colorMuted)
	flow.Space(4)
}

// item starts a block for an allow list or a host: a tinted band with a bar
// in the accent colour, the title and an optional detail in monospace.
func (r renderer) item(flow *pdf.Flow, title, detail string) {
	flow.Space(14)
	const height = 22.0
	top := flow.Reserve(height, keepAfterItem)
	doc := flow.Doc()
	doc.FillRect(flow.Left(), top, flow.Width(), height, colorAccentSoft)
	doc.FillRect(flow.Left(), top, 3, height, colorAccent)
	doc.Text(flow.Left()+11, top+14.5, pdf.Bold, 10.5, colorAccentStrong, title)
	if detail != "" {
		x := flow.Left() + 11 + pdf.TextWidth(pdf.Bold, 10.5, title) + 10
		doc.Text(x, top+14.5, pdf.Mono, 9, colorMuted, detail)
	}
	flow.Space(4)
}

func (r renderer) presets(flow *pdf.Flow) {
	flow.Space(22)
	r.section(flow, r.t.T("report.presets"), r.t.T("report.presets_intro"))
	if len(r.report.Presets) == 0 {
		flow.Paragraph(r.t.T("report.presets_none"), pdf.Regular, textSize, colorText)
		return
	}
	for _, preset := range r.report.Presets {
		r.item(flow, preset.Name, "")
		pairs := [][2]string{}
		if preset.Description != "" {
			pairs = append(pairs, [2]string{r.t.T("report.description"), preset.Description})
		}
		pairs = append(pairs,
			[2]string{r.t.T("report.used_by"), r.uses(preset.UsedBy)},
			[2]string{r.t.T("report.tls"), r.presetTLS(preset.TLSMode)})
		flow.Pairs(pairs, labelWidth, textSize)
		flow.Space(6)
		table := pdf.Table{Size: tableSize, Columns: []pdf.Column{
			{Title: r.t.T("report.col.destination"), Width: 0.42},
			{Title: r.t.T("report.col.kind"), Width: 0.2},
			{Title: r.t.T("report.col.note"), Width: 0.38},
		}}
		for _, entry := range preset.Entries {
			table.Rows = append(table.Rows, []pdf.Cell{
				{Text: entry.Value, Font: pdf.Mono},
				{Text: r.t.T("kind." + string(entry.Kind)), Color: colorMuted},
				{Text: entry.Note, Color: colorMuted},
			})
		}
		flow.Table(table)
	}
}

func (r renderer) uses(uses []Use) string {
	parts := make([]string, 0, len(uses))
	for _, use := range uses {
		if use.IsGroup {
			parts = append(parts, r.t.T("report.use_group", use.Name, use.Members))
		} else {
			parts = append(parts, r.t.T("report.use_host", use.Name))
		}
	}
	return strings.Join(parts, "\n")
}

func (r renderer) presetTLS(mode store.TLSMode) string {
	switch mode {
	case store.TLSBump:
		return r.t.T("report.tls.always")
	case store.TLSSplice:
		return r.t.T("report.tls.never")
	default:
		return r.t.T("report.tls.default")
	}
}

func (r renderer) hosts(flow *pdf.Flow) {
	flow.NewPage()
	r.section(flow, r.t.T("report.hosts"), r.t.T("report.hosts_intro"))
	for _, host := range r.report.Hosts {
		detail := ""
		if host.Name != host.Address {
			detail = host.Address
		}
		r.item(flow, host.Name, detail)
		groups := strings.Join(host.Groups, ", ")
		if groups == "" {
			groups = r.t.T("report.no_groups")
		}
		pairs := [][2]string{}
		if host.PTR != "" && host.PTR != host.Name {
			pairs = append(pairs, [2]string{r.t.T("report.ptr"), host.PTR})
		}
		pairs = append(pairs, [2]string{r.t.T("report.groups"), groups}, [2]string{r.t.T("report.tls"), r.hostTLS(host)})
		flow.Pairs(pairs, labelWidth, textSize)
		flow.Space(6)
		if len(host.Destinations) == 0 {
			flow.Paragraph(r.t.T("report.no_destinations"), pdf.Bold, textSize, colorDeny)
			continue
		}
		for _, group := range r.bySource(host.Destinations) {
			flow.Space(4)
			flow.Heading(group.label, 8.5, colorAccentStrong, keepAfterHeading)
			flow.Table(r.destinationTable(group.destinations))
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
		return r.t.T("report.host_tls.always")
	case store.TLSSplice:
		return r.t.T("report.host_tls.never")
	}
	if len(host.TLSViaGroups) > 0 {
		return r.t.T("report.host_tls.group", strings.Join(host.TLSViaGroups, ", "))
	}
	return r.t.T("report.host_tls.none")
}

func (r renderer) destinationTable(destinations []Destination) pdf.Table {
	table := pdf.Table{Size: tableSize, Columns: []pdf.Column{
		{Title: r.t.T("report.col.destination"), Width: 0.39},
		{Title: r.t.T("report.col.kind"), Width: 0.2},
		{Title: r.t.T("report.col.port"), Width: 0.1},
		{Title: r.t.T("report.col.valid"), Width: 0.17},
		{Title: r.t.T("report.col.tls"), Width: 0.14},
	}}
	for _, destination := range destinations {
		port := pdf.Cell{Text: "–", Color: colorMuted}
		if destination.Override.Port > 0 {
			port = pdf.Cell{Text: strconv.Itoa(destination.Override.Port) + " " + destination.Override.Protocol, Font: pdf.Mono}
		}
		valid := pdf.Cell{Text: r.t.T("ttl.permanent"), Color: colorMuted}
		if !destination.ExpiresAt.IsZero() {
			valid = pdf.Cell{Text: r.datetime(destination.ExpiresAt)}
		}
		table.Rows = append(table.Rows, []pdf.Cell{
			{Text: destination.Value, Font: pdf.Mono},
			{Text: r.t.T("kind." + string(destination.Kind)), Color: colorMuted},
			port,
			valid,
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
			parts = append(parts, r.t.T("report.source.host"))
		case source.Kind == SourceGroup:
			parts = append(parts, r.t.T("report.source.group", source.Group))
		case source.Group != "":
			parts = append(parts, r.t.T("report.source.preset_group", source.Preset, source.Group))
		default:
			parts = append(parts, r.t.T("report.source.preset", source.Preset))
		}
	}
	return strings.Join(parts, " + ")
}

// destinationTLS shows explicit markings as badges, like the web interface;
// "as host" stays plain text.
func (r renderer) destinationTLS(marking string) pdf.Cell {
	switch marking {
	case TLSAlways:
		return pdf.Cell{Text: r.t.T("report.tls.always"), Badge: &pdf.Badge{Stroke: colorTLS, Fill: colorTLSSoft}}
	case TLSNever:
		return pdf.Cell{Text: r.t.T("report.tls.never"), Badge: &pdf.Badge{Stroke: colorMuted, Fill: colorSurface}}
	default:
		return pdf.Cell{Text: r.t.T("report.tls.default"), Color: colorMuted}
	}
}

func (r renderer) framework(flow *pdf.Flow) {
	flow.Space(26)
	r.section(flow, r.t.T("report.framework"), r.t.T("report.framework_intro"))
	r.item(flow, r.t.T("report.ports"), "")
	if len(r.report.Ports) == 0 {
		flow.Paragraph(r.t.T("report.ports_none"), pdf.Regular, textSize, colorText)
	} else {
		ports := pdf.Table{Size: tableSize, Columns: []pdf.Column{
			{Title: r.t.T("report.col.port"), Width: 0.15},
			{Title: r.t.T("report.col.protocol"), Width: 0.2},
			{Title: r.t.T("report.col.note"), Width: 0.65},
		}}
		for _, port := range r.report.Ports {
			ports.Rows = append(ports.Rows, []pdf.Cell{
				{Text: strconv.Itoa(port.Port), Font: pdf.Mono},
				{Text: port.Protocol},
				{Text: port.Note, Color: colorMuted},
			})
		}
		flow.Table(ports)
	}
	r.item(flow, r.t.T("report.tls_exceptions"), "")
	if len(r.report.TLSExceptions) == 0 {
		flow.Paragraph(r.t.T("report.tls_exceptions_none"), pdf.Regular, textSize, colorText)
		return
	}
	exceptions := pdf.Table{Size: tableSize, Columns: []pdf.Column{
		{Title: r.t.T("report.col.destination"), Width: 0.42},
		{Title: r.t.T("report.col.kind"), Width: 0.2},
		{Title: r.t.T("report.col.note"), Width: 0.38},
	}}
	for _, exception := range r.report.TLSExceptions {
		exceptions.Rows = append(exceptions.Rows, []pdf.Cell{
			{Text: exception.Value, Font: pdf.Mono},
			{Text: r.t.T("kind." + string(exception.Kind)), Color: colorMuted},
			{Text: exception.Note, Color: colorMuted},
		})
	}
	flow.Table(exceptions)
}

// footers writes the system, the export time and the page number on every
// page once the number of pages is known.
func (r renderer) footers(doc *pdf.Document) {
	left := r.t.T("report.footer", r.meta.Hostname, r.datetime(r.meta.GeneratedAt))
	total := doc.PageCount()
	y := pdf.PageHeight - margin/2
	for i := 0; i < total; i++ {
		doc.SetPage(i)
		doc.Line(margin, y-12, pdf.PageWidth-margin, y-12, 0.5, colorLine)
		doc.Text(margin, y, pdf.Regular, 7.5, colorMuted, left)
		page := r.t.T("report.page", i+1, total)
		doc.Text(pdf.PageWidth-margin-pdf.TextWidth(pdf.Regular, 7.5, page), y, pdf.Regular, 7.5, colorMuted, page)
	}
}
