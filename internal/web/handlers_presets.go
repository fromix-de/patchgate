package web

import (
	"bytes"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/fromix-de/patchgate/internal/presets"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

const maxNoteLength = 200

var importFormats = map[string]presets.Format{
	".json": presets.JSON,
	".yaml": presets.YAML,
	".yml":  presets.YAML,
}

// Values of the list filter "show".
const (
	presetsShowAssigned   = "assigned"
	presetsShowUnassigned = "unassigned"
)

// presetUse is one group or host an allow list is assigned to. Members is
// the number of hosts in a group.
type presetUse struct {
	Target  store.TargetInfo
	Members int
}

type presetRow struct {
	store.Preset
	Uses []presetUse
}

type presetCounts struct {
	All, Assigned, Unassigned int
}

type presetsPage struct {
	Rows   []presetRow
	Show   string
	Search string
	Counts presetCounts
}

type presetPage struct {
	Preset   store.Preset
	Rules    []store.PresetRule
	Uses     []presetUse
	Hosts    int // distinct hosts the list reaches, directly or through a group
	Groups   []store.Group
	Clients  []store.Client
	Kinds    []rule.Kind
	TLSModes []store.TLSMode
}

// presetUses returns the uses of every assigned preset, keyed by preset id.
func presetUses(assignments []store.Assignment, groups []store.Group) map[int64][]presetUse {
	members := make(map[int64]int, len(groups))
	for _, group := range groups {
		members[group.ID] = group.MemberCount
	}
	uses := map[int64][]presetUse{}
	for _, assignment := range assignments {
		uses[assignment.PresetID] = append(uses[assignment.PresetID],
			presetUse{Target: assignment.Target, Members: members[assignment.Target.GroupID]})
	}
	return uses
}

func (s *Server) handlePresets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := s.store.Q()
	data := presetsPage{Show: r.URL.Query().Get("show"), Search: strings.TrimSpace(r.URL.Query().Get("q"))}
	list, err := q.SearchPresets(ctx, data.Search)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	assignments, err := q.ListAssignments(ctx, store.RuleFilter{})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	groups, err := q.ListGroups(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	uses := presetUses(assignments, groups)
	for _, preset := range list {
		row := presetRow{Preset: preset, Uses: uses[preset.ID]}
		data.Counts.All++
		if len(row.Uses) > 0 {
			data.Counts.Assigned++
		} else {
			data.Counts.Unassigned++
		}
		if data.Show == presetsShowAssigned && len(row.Uses) == 0 || data.Show == presetsShowUnassigned && len(row.Uses) > 0 {
			continue
		}
		data.Rows = append(data.Rows, row)
	}
	s.renderer.render(w, r, http.StatusOK, "presets", "nav.presets", data)
}

func (s *Server) handleCreatePreset(w http.ResponseWriter, r *http.Request) {
	name, description, err := groupForm(r)
	if err != nil {
		s.fail(w, r, "/presets", err)
		return
	}
	ctx := r.Context()
	var id int64
	err = s.store.InTx(ctx, func(q store.Queries) error {
		var err error
		if id, err = q.CreatePreset(ctx, name, description, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "preset.create", name)
	})
	if err != nil {
		s.fail(w, r, "/presets", err)
		return
	}
	redirect(w, r, "/presets/"+strconv.FormatInt(id, 10), "saved")
}

func (s *Server) handlePreset(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	q := s.store.Q()
	data := presetPage{Kinds: rule.Kinds, TLSModes: store.TLSModes}
	var err error
	if data.Preset, err = q.PresetByID(ctx, id); err != nil {
		s.serverError(w, r, err)
		return
	}
	if data.Rules, err = q.PresetRules(ctx, id); err != nil {
		s.serverError(w, r, err)
		return
	}
	assignments, err := q.ListAssignments(ctx, store.RuleFilter{})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	groups, err := q.ListGroups(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	clients, err := q.ListClients(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	memberships, err := q.Memberships(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	data.Uses = presetUses(assignments, groups)[id]
	data.Hosts = reachedHosts(data.Uses, memberships)
	assigned := map[store.Target]bool{}
	for _, use := range data.Uses {
		assigned[use.Target.Target] = true
	}
	for _, group := range groups {
		if !assigned[store.GroupTarget(group.ID)] {
			data.Groups = append(data.Groups, group)
		}
	}
	for _, client := range clients {
		if !assigned[store.ClientTarget(client.ID)] {
			data.Clients = append(data.Clients, client)
		}
	}
	s.renderer.render(w, r, http.StatusOK, "preset", "preset.title", data)
}

// reachedHosts counts the distinct hosts a list applies to: hosts it is
// assigned to and members of groups it is assigned to.
func reachedHosts(uses []presetUse, memberships map[int64][]int64) int {
	hosts := map[int64]bool{}
	groups := map[int64]bool{}
	for _, use := range uses {
		if use.Target.IsGroup() {
			groups[use.Target.GroupID] = true
		} else {
			hosts[use.Target.ClientID] = true
		}
	}
	for clientID, groupIDs := range memberships {
		for _, groupID := range groupIDs {
			if groups[groupID] {
				hosts[clientID] = true
			}
		}
	}
	return len(hosts)
}

// handleAssignPreset assigns a list to a group or host chosen on the list's
// own page. The form value target is "group:<id>" or "client:<id>".
func (s *Server) handleAssignPreset(w http.ResponseWriter, r *http.Request) {
	presetID, ok := pathID(r, "preset")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := "/presets/" + strconv.FormatInt(presetID, 10)
	target, err := parseAssignTarget(r.PostFormValue("target"))
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	exists := func(q store.Queries) error {
		if target.IsGroup() {
			_, err := q.GroupByID(r.Context(), target.GroupID)
			return err
		}
		_, err := q.ClientByID(r.Context(), target.ClientID)
		return err
	}
	subject := fmt.Sprintf("client=%d", target.ClientID)
	if target.IsGroup() {
		subject = fmt.Sprintf("group=%d", target.GroupID)
	}
	s.togglePreset(w, r, target, back, exists, subject)
}

// parseAssignTarget reads "group:<id>" or "client:<id>".
func parseAssignTarget(value string) (store.Target, error) {
	kind, rawID, found := strings.Cut(value, ":")
	id, err := strconv.ParseInt(rawID, 10, 64)
	if !found || err != nil || id <= 0 {
		return store.Target{}, errInvalidInput
	}
	switch kind {
	case "group":
		return store.GroupTarget(id), nil
	case "client":
		return store.ClientTarget(id), nil
	}
	return store.Target{}, errInvalidInput
}

func (s *Server) handleUpdatePreset(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := "/presets/" + strconv.FormatInt(id, 10)
	name, description, err := groupForm(r)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	ctx := r.Context()
	err = s.store.InTx(ctx, func(q store.Queries) error {
		if err := q.UpdatePreset(ctx, id, name, description, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "preset.update", fmt.Sprintf("preset=%d name=%q", id, name))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}

func (s *Server) handleDeletePreset(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		preset, err := q.PresetByID(ctx, id)
		if err != nil {
			return err
		}
		if err := q.DeletePreset(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "preset.delete", preset.Name)
	})
	if err != nil {
		s.fail(w, r, "/presets/"+strconv.FormatInt(id, 10), err)
		return
	}
	redirect(w, r, "/presets", "deleted")
}

func (s *Server) handleAddPresetRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := "/presets/" + strconv.FormatInt(id, 10)
	kind, err := rule.ParseKind(r.PostFormValue("kind"))
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	value, err := rule.Normalize(kind, r.PostFormValue("value"))
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	note, err := validate.Text(r.PostFormValue("note"), maxNoteLength)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if err := q.AddPresetRule(ctx, id, kind, value, note, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "preset.rule.add", fmt.Sprintf("preset=%d %s %s", id, kind, value))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "rule_added")
}

func (s *Server) handleDeletePresetRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	ruleID, ruleOK := pathID(r, "rule")
	if !ok || !ruleOK {
		http.NotFound(w, r)
		return
	}
	back := "/presets/" + strconv.FormatInt(id, 10)
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		if err := q.DeletePresetRule(ctx, id, ruleID, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "preset.rule.delete", fmt.Sprintf("preset=%d rule=%d", id, ruleID))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "rule_deleted")
}

func (s *Server) handleExportPresets(w http.ResponseWriter, r *http.Request) {
	format, err := presets.ParseFormat(r.URL.Query().Get("format"))
	if err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	document, err := presets.Export(r.Context(), s.store.Q())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var buffer bytes.Buffer
	if err := presets.Encode(&buffer, document, format); err != nil {
		s.serverError(w, r, err)
		return
	}
	contentType := map[presets.Format]string{presets.JSON: "application/json", presets.YAML: "application/yaml"}[format]
	w.Header().Set("Content-Type", contentType+"; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="presets.`+string(format)+`"`)
	if _, err := buffer.WriteTo(w); err != nil {
		s.logger.Debug("writing export failed", "error", err)
	}
}

func (s *Server) handleImportPresets(w http.ResponseWriter, r *http.Request) {
	file, header, err := r.FormFile("file")
	if err != nil {
		s.fail(w, r, "/presets", errInvalidInput)
		return
	}
	defer file.Close()
	format, ok := importFormats[strings.ToLower(path.Ext(header.Filename))]
	if !ok {
		s.fail(w, r, "/presets", errInvalidInput)
		return
	}
	document, err := presets.Decode(file, format, s.conf().HTTP.MaxImportBytes)
	if err != nil {
		s.logger.Info("preset import rejected", "error", err)
		s.fail(w, r, "/presets", errInvalidInput)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if err := presets.Import(ctx, q, document, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "preset.import", fmt.Sprintf("%d presets", len(document.Presets)))
	})
	if err != nil {
		s.fail(w, r, "/presets", err)
		return
	}
	redirect(w, r, "/presets", "imported")
}
