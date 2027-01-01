package web

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// What the handlers that change approvals share.

const maxNoteLength = 200

// mutation is a change in a transaction; it returns the details for the audit
// log.
type mutation = func(ctx context.Context, q store.Queries) (details string, err error)

// change carries out a change of the approvals with its audit entry and
// activates it.
func (s *Server) change(r *http.Request, action string, mutate mutation) error {
	return webui.Change(s.Server, r, s.applier.Change, action, mutate)
}

// record carries out a change that does not affect the configuration of
// Squid, with its audit entry.
func (s *Server) record(r *http.Request, action string, mutate mutation) error {
	return webui.Change(s.Server, r, s.store.InTx, action, mutate)
}

// presetPath is the page of an allow list.
func presetPath(id int64) string { return fmt.Sprintf("/presets/%d", id) }

// targetPath is the page of a host or a group.
func targetPath(target store.Target) string {
	if target.IsGroup() {
		return webui.GroupPath(target.GroupID)
	}
	return webui.ClientPath(target.ClientID)
}

// describeTarget names a target for the audit log. An empty one stands for
// all hosts.
func describeTarget(target store.Target) string {
	switch {
	case target.ClientID > 0:
		return fmt.Sprintf("client=%d", target.ClientID)
	case target.GroupID > 0:
		return fmt.Sprintf("group=%d", target.GroupID)
	}
	return "all"
}

// targetExists returns an error for a target that is not in the database.
func targetExists(ctx context.Context, q store.Queries, target store.Target) error {
	if target.IsGroup() {
		_, err := q.GroupByID(ctx, target.GroupID)
		return err
	}
	_, err := q.ClientByID(ctx, target.ClientID)
	return err
}

// parseTarget reads "group:<id>" or "client:<id>".
func parseTarget(value string) (store.Target, error) {
	kind, number, _ := strings.Cut(value, ":")
	id, err := strconv.ParseInt(number, 10, 64)
	switch {
	case err != nil || id <= 0:
	case kind == "group":
		return store.GroupTarget(id), nil
	case kind == "client":
		return store.ClientTarget(id), nil
	}
	return store.Target{}, webui.ErrInvalidInput
}

// parseDestination reads the kind and the value of a destination.
func parseDestination(kind, value string) (rule.Kind, string, error) {
	parsed, err := rule.ParseKind(kind)
	if err != nil {
		return "", "", err
	}
	value, err = rule.Normalize(parsed, value)
	return parsed, value, err
}

// splitPresets divides the lists into those assigned to a target and the
// others.
func splitPresets(presets []store.Preset, assigned []int64) (direct, other []store.Preset) {
	for _, preset := range presets {
		if slices.Contains(assigned, preset.ID) {
			direct = append(direct, preset)
		} else {
			other = append(other, preset)
		}
	}
	return direct, other
}
