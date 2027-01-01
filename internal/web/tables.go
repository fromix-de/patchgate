package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// All lists are shown by the shared table of libgate. In the settings their
// changes go to the draft. Outside, an entry is removed at once; only users
// with the right get buttons there, the routes check it themselves.

// text translates a key for the user of a request.
type text func(key string, args ...any) string

func (s *Server) tableText(r *http.Request) text { return s.Renderer.Translator(r).T }

// created is the cell with time and author of an entry.
func (s *Server) created(at time.Time, by string) webui.EditCell {
	return webui.EditCell{Text: s.Renderer.DateTime(at), Detail: by}
}

// removal is the form that removes an entry after a question.
func removal(path, question, returnTo string) *webui.EditForm {
	form := &webui.EditForm{Path: path, Confirm: question}
	if returnTo != "" {
		form.Hidden = []webui.EditValue{{Name: "return_to", Value: returnTo}}
	}
	return form
}

func noteField(t text, value string) webui.EditCell {
	return webui.EditCell{Fields: []webui.EditField{{Name: "note", Label: t("preset.note"), Value: value, MaxLength: 200}}}
}

// portTable lists the allowed ports with their protocol. Its changes go to
// the draft of the settings.
func (s *Server) portTable(t text, ports []store.Port) webui.EditTable {
	table := webui.EditTable{ID: "ports", Action: portsPath, Columns: []webui.EditColumn{
		{Label: t("rule.port"), Width: 15}, {Label: t("rule.protocol"), Width: 25}, {Label: t("preset.note"), Width: 30}}}
	protocol := func(value string) webui.EditCell {
		field := webui.EditField{Name: "protocol", Label: t("rule.protocol"), Value: value}
		for _, p := range rule.Protocols {
			field.Options = append(field.Options, webui.EditOption{Value: p, Label: t("protocol." + p)})
		}
		return webui.EditCell{Fields: []webui.EditField{field}}
	}
	for _, port := range ports {
		number := strconv.Itoa(port.Port)
		key, title := "port "+number, t("rule.port")+" "+number
		table.Rows = append(table.Rows, webui.EditRow{Cells: []webui.EditCell{{Text: number, Mono: true}, protocol(port.Protocol), noteField(t, port.Note)},
			Edit:   &webui.EditForm{Key: key, Title: title, Hidden: []webui.EditValue{{Name: "port", Value: number}, {Name: "change", Value: "1"}}},
			Remove: &webui.EditForm{Key: key, Title: title + ": " + t("table.remove"), Hidden: []webui.EditValue{{Name: "old_port", Value: number}, webui.RemoveEntry}}})
	}
	table.New = &webui.EditRow{Verb: t("ports.add"), Edit: &webui.EditForm{Title: t("ports.add")}, Notes: []string{t("ports.save_hint")},
		Cells: []webui.EditCell{{Mono: true, Fields: []webui.EditField{{Name: "port", Label: t("rule.port"), Required: true,
			MaxLength: 5, Pattern: "[1-9][0-9]*", Hint: t("ports.port_hint")}}}, protocol(""), noteField(t, "")}}
	return table
}

// tlsExceptionTable lists the destinations that are never decrypted. They
// can be changed once there is a usable CA. An entry is named by type and
// value: its number may differ on the other node of a pair.
func (s *Server) tlsExceptionTable(t text, exceptions []store.TLSException, ready bool) webui.EditTable {
	table := webui.EditTable{ID: "exceptions", Action: tlsExceptionsPath, Columns: []webui.EditColumn{
		{Label: t("rule.kind"), Width: 20}, {Label: t("rule.value"), Width: 25}, {Label: t("preset.note"), Width: 20}, {Label: t("rule.created"), Width: 20}}}
	for _, e := range exceptions {
		row := webui.EditRow{Cells: []webui.EditCell{{Text: t("kind." + string(e.Kind))}, {Text: e.Value, Mono: true},
			{Text: e.Note}, s.created(e.CreatedAt, e.CreatedBy)}}
		if ready {
			row.Remove = &webui.EditForm{Key: string(e.Kind) + " " + e.Value, Title: t("tls.exceptions") + ": " + e.Value + ": " + t("table.remove"),
				Hidden: []webui.EditValue{{Name: "old_type", Value: string(e.Kind)}, {Name: "old_value", Value: e.Value}, webui.RemoveEntry}}
		}
		table.Rows = append(table.Rows, row)
	}
	if ready {
		kind := webui.EditField{Name: "type", Label: t("rule.kind")}
		for _, k := range rule.DomainKinds {
			kind.Options = append(kind.Options, webui.EditOption{Value: string(k), Label: t("kind." + string(k))})
		}
		table.New = &webui.EditRow{Verb: t("tls.exceptions_add"), Edit: &webui.EditForm{Title: t("tls.exceptions")}, Cells: []webui.EditCell{
			{Fields: []webui.EditField{kind}},
			{Mono: true, Fields: []webui.EditField{{Name: "value", Label: t("rule.value"), Required: true, MaxLength: 253}}},
			noteField(t, ""), {}}}
	}
	return table
}

// targetCell names the host or group an entry applies to.
func targetCell(t text, target store.TargetInfo) webui.EditCell {
	if target.IsGroup() {
		return webui.EditCell{Text: t("source.group", target.Name), Link: fmt.Sprintf("/groups/%d", target.GroupID)}
	}
	return webui.EditCell{Text: target.Name, Link: fmt.Sprintf("/clients/%d", target.ClientID)}
}

// ruleTable lists the rules of all hosts and groups.
func (s *Server) ruleTable(r *http.Request, rules []store.Rule, returnTo string) webui.EditTable {
	t := s.tableText(r)
	table := webui.EditTable{ID: "rules", Direct: true, Columns: []webui.EditColumn{{Label: t("rules.target"), Width: 20},
		{Label: t("rule.kind"), Width: 15}, {Label: t("rule.value"), Width: 20}, {Label: t("rule.ttl"), Width: 15}, {Label: t("rule.created"), Width: 15}}}
	for _, entry := range rules {
		value := webui.EditCell{Text: entry.Value, Mono: true}
		var more []string
		if !entry.Override.IsZero() {
			more = append(more, fmt.Sprintf(":%d %s", entry.Override.Port, entry.Override.Protocol))
		}
		if entry.TLSBump {
			more = append(more, t("tls.always_badge"))
		}
		value.Detail = strings.Join(more, ", ")
		ttl := t("ttl.permanent")
		if !entry.Permanent() {
			ttl = t("rule.until") + " " + s.Renderer.DateTime(entry.ExpiresAt)
		}
		row := webui.EditRow{Cells: []webui.EditCell{targetCell(t, entry.Target), {Text: t("kind." + string(entry.Kind))}, value,
			{Text: ttl}, s.created(entry.CreatedAt, entry.CreatedBy)}}
		if webui.CurrentUser(r).MayEditRules() {
			row.Remove, row.RemoveVerb = removal(fmt.Sprintf("/rules/%d/delete", entry.ID), t("confirm.revoke"), returnTo), t("action.revoke")
		}
		table.Rows = append(table.Rows, row)
	}
	return table
}

// assignmentTable lists the allow lists assigned to hosts and groups.
func (s *Server) assignmentTable(r *http.Request, assignments []store.Assignment, returnTo string) webui.EditTable {
	t := s.tableText(r)
	table := webui.EditTable{ID: "assignments", Direct: true, Columns: []webui.EditColumn{{Label: t("rules.target"), Width: 20},
		{Label: t("preset.label"), Width: 40}, {Label: t("rule.created"), Width: 25}}}
	for _, a := range assignments {
		row := webui.EditRow{Cells: []webui.EditCell{targetCell(t, a.Target),
			{Text: a.PresetName, Link: fmt.Sprintf("/presets/%d", a.PresetID)}, s.created(a.CreatedAt, a.CreatedBy)}}
		if webui.CurrentUser(r).MayEditRules() {
			row.Remove, row.RemoveVerb = removal(fmt.Sprintf("/assignments/%d/delete", a.ID), t("confirm.revoke"), returnTo), t("action.revoke")
		}
		table.Rows = append(table.Rows, row)
	}
	return table
}

// ignoredTable lists the destinations that stay blocked without a decision.
func (s *Server) ignoredTable(r *http.Request, entries []store.Ignored, hits map[int64]int64) webui.EditTable {
	t := s.tableText(r)
	table := webui.EditTable{ID: "ignored", Direct: true, Columns: []webui.EditColumn{{Label: t("ignored.destination"), Width: 25},
		{Label: t("ignored.scope"), Width: 15}, {Label: t("ignored.note"), Width: 15}, {Label: t("ignored.hits", ignoredHitDays), Width: 15},
		{Label: t("ignored.created"), Width: 15}}}
	for _, entry := range entries {
		scope := webui.EditCell{Text: t("ignored.all_hosts")}
		if !entry.AllHosts() {
			scope = targetCell(t, entry.Target)
		}
		row := webui.EditRow{Cells: []webui.EditCell{{Text: entry.Value, Mono: true, Detail: t("kind." + string(entry.Kind))}, scope,
			{Text: entry.Note}, {Text: strconv.FormatInt(hits[entry.ID], 10)}, s.created(entry.CreatedAt, entry.CreatedBy)}}
		if webui.CurrentUser(r).MayApprove() {
			row.Remove, row.RemoveVerb = removal(fmt.Sprintf("/ignored/%d/delete", entry.ID), t("confirm.unignore"), "/ignored"), t("action.unignore")
		}
		table.Rows = append(table.Rows, row)
	}
	return table
}
