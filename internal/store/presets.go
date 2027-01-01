package store

import (
	"context"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"

	core "github.com/fromix-de/libgate/store"
)

// Preset is a reusable collection of whitelist entries.
type Preset struct {
	ID          int64
	Name        string
	Description string
	RuleCount   int
	CreatedAt   time.Time
	UpdatedAt   time.Time
	// TLSMode decides for the preset's destinations: inherit (as the client
	// or group says), bump (always decrypt) or splice (never decrypt).
	TLSMode TLSMode
	// NoBump and ForceBump are TLSMode as flags.
	NoBump    bool
	ForceBump bool
}

// PresetRule is one entry of a preset.
type PresetRule struct {
	ID       int64
	PresetID int64
	Kind     rule.Kind
	Value    string
	Note     string
}

const presetSelect = `SELECT p.id, p.name, p.description, p.created_at, p.updated_at, p.tls_mode,
	(SELECT COUNT(*) FROM preset_rules r WHERE r.preset_id = p.id)
	FROM presets p`

func scanPreset(row core.Row) (Preset, error) {
	var preset Preset
	var created, updated int64
	if err := row.Scan(&preset.ID, &preset.Name, &preset.Description, &created, &updated, &preset.TLSMode, &preset.RuleCount); err != nil {
		return Preset{}, err
	}
	preset.NoBump, preset.ForceBump = preset.TLSMode == TLSSplice, preset.TLSMode == TLSBump
	preset.CreatedAt = core.FromUnix(created)
	preset.UpdatedAt = core.FromUnix(updated)
	return preset, nil
}

// ListPresets returns all presets ordered by name.
func (q Queries) ListPresets(ctx context.Context) ([]Preset, error) {
	return q.SearchPresets(ctx, "")
}

// SearchPresets returns the presets whose name, description or one of whose
// entries (value or note) contains term, ignoring case, ordered by name. An
// empty term matches all presets.
func (q Queries) SearchPresets(ctx context.Context, term string) ([]Preset, error) {
	term = strings.ToLower(strings.TrimSpace(term))
	rows, err := q.q.QueryContext(ctx, presetSelect+`
		WHERE ? = '' OR instr(lower(p.name), ?) > 0 OR instr(lower(p.description), ?) > 0
		   OR EXISTS (SELECT 1 FROM preset_rules r WHERE r.preset_id = p.id
		              AND (instr(lower(r.value), ?) > 0 OR instr(lower(r.note), ?) > 0))
		ORDER BY p.name`, term, term, term, term, term)
	return core.List("presets", scanPreset, rows, err)
}

// PresetByID returns one preset.
func (q Queries) PresetByID(ctx context.Context, id int64) (Preset, error) {
	return core.Get("preset", scanPreset, q.q.QueryRowContext(ctx, presetSelect+" WHERE p.id = ?", id))
}

// PresetByName returns the preset with the given name.
func (q Queries) PresetByName(ctx context.Context, name string) (Preset, error) {
	return core.Get("preset", scanPreset, q.q.QueryRowContext(ctx, presetSelect+" WHERE p.name = ?", name))
}

// CreatePreset inserts a preset.
func (q Queries) CreatePreset(ctx context.Context, name, description string, now time.Time) (int64, error) {
	id, err := core.InsertID(q.q.ExecContext(ctx,
		"INSERT INTO presets (name, description, created_at, updated_at) VALUES (?, ?, ?, ?)",
		name, description, core.UnixTime(now), core.UnixTime(now)))
	return id, core.Wrap("create preset", err)
}

// UpdatePreset changes name and description of a preset.
func (q Queries) UpdatePreset(ctx context.Context, id int64, name, description string, now time.Time) error {
	result, err := q.q.ExecContext(ctx, "UPDATE presets SET name = ?, description = ?, updated_at = ? WHERE id = ?",
		name, description, core.UnixTime(now), id)
	if err != nil && core.IsUniqueViolation(err) {
		return ErrConflict
	}
	return core.Wrap("update preset", core.AffectedOne(result, err))
}

// DeletePreset removes a preset with its rules and assignments.
func (q Queries) DeletePreset(ctx context.Context, id int64) error {
	return core.Wrap("delete preset", core.AffectedOne(q.q.ExecContext(ctx, "DELETE FROM presets WHERE id = ?", id)))
}

// PresetRules returns the entries of a preset.
func (q Queries) PresetRules(ctx context.Context, presetID int64) ([]PresetRule, error) {
	rows, err := q.q.QueryContext(ctx,
		"SELECT id, preset_id, kind, value, note FROM preset_rules WHERE preset_id = ? ORDER BY kind, value", presetID)
	return core.List("preset rules", func(r core.Row) (PresetRule, error) {
		var entry PresetRule
		err := r.Scan(&entry.ID, &entry.PresetID, &entry.Kind, &entry.Value, &entry.Note)
		return entry, err
	}, rows, err)
}

// AddPresetRule adds an already normalised entry to a preset.
func (q Queries) AddPresetRule(ctx context.Context, presetID int64, kind rule.Kind, value, note string, now time.Time) error {
	if _, err := core.InsertID(q.q.ExecContext(ctx,
		"INSERT INTO preset_rules (preset_id, kind, value, note) VALUES (?, ?, ?, ?)", presetID, kind, value, note)); err != nil {
		return core.Wrap("add preset rule", err)
	}
	return q.touchPreset(ctx, presetID, now)
}

// DeletePresetRule removes an entry from a preset.
func (q Queries) DeletePresetRule(ctx context.Context, presetID, ruleID int64, now time.Time) error {
	if err := core.AffectedOne(q.q.ExecContext(ctx,
		"DELETE FROM preset_rules WHERE id = ? AND preset_id = ?", ruleID, presetID)); err != nil {
		return core.Wrap("delete preset rule", err)
	}
	return q.touchPreset(ctx, presetID, now)
}

// ClearPresetRules removes all entries of a preset (used by import).
func (q Queries) ClearPresetRules(ctx context.Context, presetID int64) error {
	_, err := q.q.ExecContext(ctx, "DELETE FROM preset_rules WHERE preset_id = ?", presetID)
	return core.Wrap("clear preset rules", err)
}

func (q Queries) touchPreset(ctx context.Context, presetID int64, now time.Time) error {
	return core.Wrap("touch preset", core.AffectedOne(q.q.ExecContext(ctx,
		"UPDATE presets SET updated_at = ? WHERE id = ?", core.UnixTime(now), presetID)))
}
