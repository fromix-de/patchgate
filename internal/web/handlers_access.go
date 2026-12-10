package web

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/check"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// This file holds what the host and group pages share: the list beside the
// detail, the table "what applies" and the check field.

// effectiveRow is one line of "what applies": an entry with its source.
type effectiveRow struct {
	Kind      rule.Kind
	Value     string
	Override  rule.Override
	Note      string
	Source    string // direct, group or preset
	GroupID   int64  // group of a group rule, or the group a preset comes through
	GroupName string
	PresetID  int64
	Preset    string
	RuleID    int64 // direct rules only: can be revoked here
	TLSBump   bool  // the destination is always decrypted
	ExpiresAt time.Time
}

// Permanent reports whether the entry does not expire.
func (e effectiveRow) Permanent() bool { return e.ExpiresAt.IsZero() }

// effective is the table "what applies" with its counts.
type effective struct {
	Rows []effectiveRow
	// Destinations counts distinct destinations; the other counts are by
	// source, so a destination with two sources is counted in both.
	Destinations int
	Direct       int
	FromGroups   int
	FromPresets  int
}

func (e *effective) add(row effectiveRow) {
	e.Rows = append(e.Rows, row)
}

func (e *effective) finish() {
	sort.SliceStable(e.Rows, func(i, j int) bool {
		if e.Rows[i].Value != e.Rows[j].Value {
			return e.Rows[i].Value < e.Rows[j].Value
		}
		return sourceOrder(e.Rows[i].Source) < sourceOrder(e.Rows[j].Source)
	})
	destinations := map[string]struct{}{}
	counts := map[string]map[string]struct{}{"direct": {}, "group": {}, "preset": {}}
	for _, row := range e.Rows {
		key := string(row.Kind) + "|" + row.Value + "|" + strconv.Itoa(row.Override.Port) + row.Override.Protocol
		destinations[key] = struct{}{}
		counts[row.Source][key] = struct{}{}
	}
	e.Destinations = len(destinations)
	e.Direct, e.FromGroups, e.FromPresets = len(counts["direct"]), len(counts["group"]), len(counts["preset"])
}

// listBlock is one allow list with the entries it adds: assigned to the
// host itself (GroupID 0) or through one of its groups.
type listBlock struct {
	PresetID  int64
	Preset    string
	GroupID   int64
	GroupName string
	Rows      []effectiveRow
}

// Exceptions returns the rules of the target and its groups, without the
// entries of allow lists.
func (e effective) Exceptions() []effectiveRow {
	var rows []effectiveRow
	for _, row := range e.Rows {
		if row.Source != "preset" {
			rows = append(rows, row)
		}
	}
	return rows
}

// Lists returns the entries of allow lists, one block per list and the way
// it is assigned: lists of the host itself first, then by group and list name.
func (e effective) Lists() []listBlock {
	var blocks []listBlock
	index := map[[2]int64]int{}
	for _, row := range e.Rows {
		if row.Source != "preset" {
			continue
		}
		key := [2]int64{row.PresetID, row.GroupID}
		position, ok := index[key]
		if !ok {
			position = len(blocks)
			index[key] = position
			blocks = append(blocks, listBlock{PresetID: row.PresetID, Preset: row.Preset,
				GroupID: row.GroupID, GroupName: row.GroupName})
		}
		blocks[position].Rows = append(blocks[position].Rows, row)
	}
	sort.SliceStable(blocks, func(i, j int) bool {
		a, b := blocks[i], blocks[j]
		if (a.GroupID == 0) != (b.GroupID == 0) {
			return a.GroupID == 0
		}
		if a.GroupName != b.GroupName {
			return a.GroupName < b.GroupName
		}
		return a.Preset < b.Preset
	})
	return blocks
}

// barPart is one segment of a horizontal bar drawn in a 1000 wide viewBox.
type barPart struct {
	Class string
	Count int
	X, W  float64
}

// barWidth is the width of the viewBox the bars are drawn in.
const barWidth = 1000

// bar splits barWidth by the counts, with a gap between the parts. Parts
// without a count are left out; a part that has one is at least 4 wide.
func bar(classes []string, counts []int) []barPart {
	const gap, least = 4.0, 4.0
	total := 0
	for _, count := range counts {
		total += count
	}
	if total == 0 {
		return nil
	}
	var parts []barPart
	for i, count := range counts {
		if count > 0 {
			parts = append(parts, barPart{Class: classes[i], Count: count})
		}
	}
	space := barWidth - gap*float64(len(parts)-1)
	for i := range parts {
		parts[i].W = max(least, space*float64(parts[i].Count)/float64(total))
	}
	// Give the space the smallest parts took to the largest part.
	used := 0.0
	largest := 0
	for i := range parts {
		used += parts[i].W
		if parts[i].W > parts[largest].W {
			largest = i
		}
	}
	parts[largest].W -= used - space
	x := 0.0
	for i := range parts {
		parts[i].X = x
		x += parts[i].W + gap
	}
	return parts
}

// Origin is the bar "where the destinations come from": own rules, rules of
// groups and allow lists.
func (e effective) Origin() []barPart {
	return bar([]string{"direct", "group", "preset"}, []int{e.Direct, e.FromGroups, e.FromPresets})
}

func sourceOrder(source string) int {
	switch source {
	case "direct":
		return 0
	case "group":
		return 1
	}
	return 2
}

// presetRows adds the entries of the presets assigned to target.
func presetRows(ctx context.Context, q store.Queries, result *effective, target store.Target, group store.Group,
	presets map[int64]store.Preset) error {
	ids, err := q.AssignedPresetIDs(ctx, target)
	if err != nil {
		return err
	}
	for _, id := range ids {
		entries, err := q.PresetRules(ctx, id)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			result.add(effectiveRow{Kind: entry.Kind, Value: entry.Value, Note: entry.Note, Source: "preset",
				GroupID: group.ID, GroupName: group.Name, PresetID: id, Preset: presets[id].Name,
				TLSBump: presets[id].ForceBump && entry.Kind.IsDomainKind()})
		}
	}
	return nil
}

func ruleRows(result *effective, rules []store.Rule, source string, group store.Group) {
	for _, entry := range rules {
		row := effectiveRow{Kind: entry.Kind, Value: entry.Value, Override: entry.Override, Source: source,
			ExpiresAt: entry.ExpiresAt, TLSBump: entry.TLSBump, GroupID: group.ID, GroupName: group.Name}
		if source == "direct" {
			row.RuleID = entry.ID
		}
		result.add(row)
	}
}

func presetIndex(presets []store.Preset) map[int64]store.Preset {
	index := make(map[int64]store.Preset, len(presets))
	for _, preset := range presets {
		index[preset.ID] = preset
	}
	return index
}

// clientEffective collects everything that applies to a host: its own rules
// and presets, and the rules and presets of its groups.
func (s *Server) clientEffective(ctx context.Context, q store.Queries, clientID int64, groups []store.Group,
	presets map[int64]store.Preset) (effective, error) {
	var result effective
	now := s.now()
	rules, err := q.ListRules(ctx, store.RuleFilter{ClientID: clientID}, now)
	if err != nil {
		return effective{}, err
	}
	ruleRows(&result, rules, "direct", store.Group{})
	if err := presetRows(ctx, q, &result, store.ClientTarget(clientID), store.Group{}, presets); err != nil {
		return effective{}, err
	}
	for _, group := range groups {
		groupRules, err := q.ListRules(ctx, store.RuleFilter{GroupID: group.ID}, now)
		if err != nil {
			return effective{}, err
		}
		ruleRows(&result, groupRules, "group", group)
		if err := presetRows(ctx, q, &result, store.GroupTarget(group.ID), group, presets); err != nil {
			return effective{}, err
		}
	}
	result.finish()
	return result, nil
}

// groupEffective collects the rules and presets of a group. Its rules are
// "direct" here because they can be edited on the group page.
func (s *Server) groupEffective(ctx context.Context, q store.Queries, group store.Group,
	presets map[int64]store.Preset) (effective, error) {
	var result effective
	rules, err := q.ListRules(ctx, store.RuleFilter{GroupID: group.ID}, s.now())
	if err != nil {
		return effective{}, err
	}
	ruleRows(&result, rules, "direct", store.Group{})
	if err := presetRows(ctx, q, &result, store.GroupTarget(group.ID), store.Group{}, presets); err != nil {
		return effective{}, err
	}
	result.finish()
	return result, nil
}

// approveTarget is a target the check field can add a rule to.
type approveTarget struct {
	Value string // "client:<id>" or "group:<id>"
	Label string
}

// approveChoice is a rule the check field can add.
type approveChoice struct {
	Value string // "kind:value"
	Kind  rule.Kind
	Text  string
}

// checkMatch is an entry that allows the checked destination.
type checkMatch struct {
	Kind     rule.Kind
	Value    string
	Override rule.Override
	Label    string
	Path     string
	Class    string // direct, group or preset
}

// checkView is the check field with its result.
type checkView struct {
	TargetType string // client or group
	TargetID   int64
	Action     string // page path, the form submits ?check=
	Input      string
	Invalid    bool
	Done       bool
	Result     check.Result
	Matches    []checkMatch
	ReturnTo   string
	Targets    []approveTarget
	Choices    []approveChoice
}

// runCheck evaluates the check query parameter for subject.
func (s *Server) runCheck(r *http.Request, targetType string, targetID int64, subject check.Subject,
	targets []approveTarget) (checkView, error) {
	action := "/clients/" + strconv.FormatInt(targetID, 10)
	if targetType == "group" {
		action = "/groups/" + strconv.FormatInt(targetID, 10)
	}
	view := checkView{TargetType: targetType, TargetID: targetID, Action: action, Targets: targets}
	input := strings.TrimSpace(r.URL.Query().Get("check"))
	if input == "" {
		return view, nil
	}
	if len(input) > 2048 {
		input = input[:2048]
	}
	view.Input = input
	request, err := check.Parse(input)
	if err != nil {
		view.Invalid = true
		return view, nil
	}
	ctx := r.Context()
	q := s.store.Q()
	policy, err := q.LoadPolicy(ctx, s.now())
	if err != nil {
		return checkView{}, err
	}
	view.Done = true
	view.Result = check.Evaluate(policy, subject, request, s.tlsActive())
	view.ReturnTo = action + "?check=" + url.QueryEscape(input)
	groups, err := q.ListGroups(ctx)
	if err != nil {
		return checkView{}, err
	}
	presets, err := q.ListPresets(ctx)
	if err != nil {
		return checkView{}, err
	}
	view.Matches = describeMatches(s.renderer.translator(r), view.Result.Matches, groups, presets)
	if !view.Result.Allowed {
		view.Choices = approveChoices(request, view.Result)
	}
	return view, nil
}

func describeMatches(translator i18n.Translator, matches []check.Match, groups []store.Group, presets []store.Preset) []checkMatch {
	groupNames := map[int64]string{}
	for _, group := range groups {
		groupNames[group.ID] = group.Name
	}
	presetNames := presetIndex(presets)
	var result []checkMatch
	for _, match := range matches {
		item := checkMatch{Kind: match.Kind, Value: match.Value, Override: match.Override}
		switch {
		case match.Source.PresetID > 0:
			item.Class = "preset"
			item.Path = "/presets/" + strconv.FormatInt(match.Source.PresetID, 10)
			item.Label = translator.T("source.preset", presetNames[match.Source.PresetID].Name)
			if match.Source.GroupID > 0 {
				item.Label = translator.T("source.preset_via", presetNames[match.Source.PresetID].Name, groupNames[match.Source.GroupID])
			}
		case match.Source.GroupID > 0:
			item.Class = "group"
			item.Path = "/groups/" + strconv.FormatInt(match.Source.GroupID, 10)
			item.Label = translator.T("source.group", groupNames[match.Source.GroupID])
		default:
			item.Class = "direct"
			item.Label = translator.T("source.direct")
		}
		result = append(result, item)
	}
	return result
}

// approveChoices suggests rules for a blocked destination: the exact host,
// its wildcards and, when the path was the problem, URL prefixes.
func approveChoices(request check.Request, result check.Result) []approveChoice {
	var choices []approveChoice
	if result.Reason == check.ReasonPortNotAllowed {
		return nil // only the port table helps
	}
	if result.Reason == check.ReasonPathNotAllowed && request.URL != "" {
		for _, prefix := range rule.PrefixCandidates(request.URL) {
			choices = append(choices, approveChoice{Value: "prefix:" + prefix, Kind: rule.Prefix, Text: prefix})
		}
		return choices
	}
	choices = append(choices, approveChoice{Value: "domain:" + request.Host, Kind: rule.Domain, Text: request.Host})
	for _, suffix := range rule.WildcardSuffixes(request.Host) {
		choices = append(choices, approveChoice{Value: "wildcard:" + suffix, Kind: rule.Wildcard, Text: suffix})
	}
	return choices
}
