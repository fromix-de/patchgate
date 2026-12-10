// Package presets seeds the default presets and converts presets to and
// from the JSON/YAML exchange format.
package presets

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

//go:embed default_presets.yaml
var defaultPresets []byte

const (
	seededMetaKey      = "presets.seeded"
	maxDescriptionLen  = 500
	maxNoteLen         = 200
	maxPresetsInImport = 1000
	maxRulesPerPreset  = 10000
)

// Format is an exchange file format.
type Format string

// Supported exchange formats.
const (
	JSON Format = "json"
	YAML Format = "yaml"
)

// ParseFormat converts a string into a Format.
func ParseFormat(value string) (Format, error) {
	switch Format(value) {
	case JSON, YAML:
		return Format(value), nil
	default:
		return "", fmt.Errorf("unsupported format %q", value)
	}
}

// Document is the exchange format.
type Document struct {
	Presets []Preset `json:"presets" yaml:"presets"`
}

// Preset is one preset in the exchange format.
type Preset struct {
	Name        string `json:"name" yaml:"name"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	// NoTLSInspection marks destinations that are never decrypted.
	NoTLSInspection bool `json:"no_tls_inspection,omitempty" yaml:"no_tls_inspection,omitempty"`
	// AlwaysTLSInspection marks destinations that are always decrypted.
	// Setting both is an error.
	AlwaysTLSInspection bool   `json:"always_tls_inspection,omitempty" yaml:"always_tls_inspection,omitempty"`
	Rules               []Rule `json:"rules" yaml:"rules"`
}

// tlsMode converts the two flags of the exchange format.
func (p Preset) tlsMode() store.TLSMode {
	switch {
	case p.NoTLSInspection:
		return store.TLSSplice
	case p.AlwaysTLSInspection:
		return store.TLSBump
	}
	return store.TLSInherit
}

// Rule is one preset entry in the exchange format.
type Rule struct {
	Kind  string `json:"kind" yaml:"kind"`
	Value string `json:"value" yaml:"value"`
	Note  string `json:"note,omitempty" yaml:"note,omitempty"`
}

// seededNamesKey records the names of all default presets created so far.
const seededNamesKey = "presets.seeded_names"

// legacySeeded are the presets of the versions before seededNamesKey
// existed. They count as created on databases seeded by those versions.
var legacySeeded = []string{
	"Debian Updates & Security",
	"OpenBSD Base, Syspatch & Packages",
	"Windows Update & Delivery Optimization",
}

// SeedOnce creates the default presets (or those from seedFile) that were
// never created before: all of them on the very first start, later only
// those a new version adds. Presets deleted later are not recreated, a
// preset whose name is taken is skipped, and existing presets stay as they
// are.
func SeedOnce(ctx context.Context, db *store.Store, seedFile string, now time.Time) error {
	data := defaultPresets
	if seedFile != "" {
		var err error
		if data, err = os.ReadFile(seedFile); err != nil {
			return fmt.Errorf("read preset seed file: %w", err)
		}
	}
	document, err := Decode(bytes.NewReader(data), YAML, int64(len(data)))
	if err != nil {
		return fmt.Errorf("preset seed: %w", err)
	}
	return db.InTx(ctx, func(q store.Queries) error {
		seeded, err := seededNames(ctx, q)
		if err != nil {
			return err
		}
		var missing Document
		for _, preset := range document.Presets {
			if _, done := seeded[preset.Name]; done {
				continue
			}
			seeded[preset.Name] = struct{}{}
			if _, err := q.PresetByName(ctx, preset.Name); err == nil {
				continue
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			missing.Presets = append(missing.Presets, preset)
		}
		if err := Import(ctx, q, missing, now); err != nil {
			return err
		}
		names := make([]string, 0, len(seeded))
		for name := range seeded {
			names = append(names, name)
		}
		sort.Strings(names)
		encoded, err := json.Marshal(names)
		if err != nil {
			return err
		}
		if err := q.SetMeta(ctx, seededNamesKey, string(encoded)); err != nil {
			return err
		}
		if err := dropDebianCloudFront(ctx, q, now); err != nil {
			return err
		}
		return q.SetMeta(ctx, seededMetaKey, now.UTC().Format(time.RFC3339))
	})
}

// debianCloudFrontFixKey marks that dropDebianCloudFront has run.
const debianCloudFrontFixKey = "presets.fix.debian_cloudfront"

// dropDebianCloudFront removes the ".cloudfront.net" entry that earlier
// versions shipped in the Debian preset. It allowed all of Amazon CloudFront,
// while deb.debian.org and security.debian.org are requested by their own
// names. Only the entry as shipped (same note) is removed, once.
func dropDebianCloudFront(ctx context.Context, q store.Queries, now time.Time) error {
	if _, err := q.GetMeta(ctx, debianCloudFrontFixKey); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	preset, err := q.PresetByName(ctx, "Debian Updates & Security")
	switch {
	case err == nil:
		entries, err := q.PresetRules(ctx, preset.ID)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.Kind == rule.Wildcard && entry.Value == ".cloudfront.net" && entry.Note == "Debian CDN Mirror" {
				if err := q.DeletePresetRule(ctx, preset.ID, entry.ID, now); err != nil {
					return err
				}
			}
		}
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	return q.SetMeta(ctx, debianCloudFrontFixKey, now.UTC().Format(time.RFC3339))
}

// seededNames returns the names of the default presets created so far.
func seededNames(ctx context.Context, q store.Queries) (map[string]struct{}, error) {
	names := map[string]struct{}{}
	value, err := q.GetMeta(ctx, seededNamesKey)
	switch {
	case err == nil:
		var list []string
		if err := json.Unmarshal([]byte(value), &list); err != nil {
			return nil, fmt.Errorf("read %s: %w", seededNamesKey, err)
		}
		for _, name := range list {
			names[name] = struct{}{}
		}
		return names, nil
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	if _, err := q.GetMeta(ctx, seededMetaKey); err == nil {
		for _, name := range legacySeeded {
			names[name] = struct{}{}
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	return names, nil
}

// Decode reads and validates a document. Unknown fields are rejected.
func Decode(reader io.Reader, format Format, maxBytes int64) (Document, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return Document{}, fmt.Errorf("read presets: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return Document{}, errors.New("preset document too large")
	}
	var document Document
	switch format {
	case JSON:
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		err = decoder.Decode(&document)
	case YAML:
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		decoder.KnownFields(true)
		err = decoder.Decode(&document)
	default:
		return Document{}, fmt.Errorf("unsupported format %q", format)
	}
	if err != nil {
		return Document{}, fmt.Errorf("decode presets: %w", err)
	}
	return document, document.normalize()
}

func (d *Document) normalize() error {
	if len(d.Presets) > maxPresetsInImport {
		return errors.New("too many presets in document")
	}
	seen := map[string]struct{}{}
	for index := range d.Presets {
		preset := &d.Presets[index]
		if err := preset.normalize(); err != nil {
			return fmt.Errorf("preset %d: %w", index+1, err)
		}
		if _, duplicate := seen[preset.Name]; duplicate {
			return fmt.Errorf("preset %q appears twice", preset.Name)
		}
		seen[preset.Name] = struct{}{}
	}
	return nil
}

func (p *Preset) normalize() error {
	var err error
	if p.Name, err = validate.Name(p.Name); err != nil {
		return err
	}
	if p.Description, err = validate.Text(p.Description, maxDescriptionLen); err != nil {
		return err
	}
	if p.NoTLSInspection && p.AlwaysTLSInspection {
		return errors.New("no_tls_inspection and always_tls_inspection exclude each other")
	}
	if len(p.Rules) > maxRulesPerPreset {
		return errors.New("too many rules")
	}
	for index := range p.Rules {
		entry := &p.Rules[index]
		kind, err := rule.ParseKind(entry.Kind)
		if err != nil {
			return fmt.Errorf("rule %d: %w", index+1, err)
		}
		if entry.Value, err = rule.Normalize(kind, entry.Value); err != nil {
			return fmt.Errorf("rule %d (%s): %w", index+1, entry.Value, err)
		}
		if entry.Note, err = validate.Text(entry.Note, maxNoteLen); err != nil {
			return fmt.Errorf("rule %d note: %w", index+1, err)
		}
	}
	return nil
}

// Import creates or replaces presets by name. The rules of an existing
// preset are replaced; its assignments are kept.
func Import(ctx context.Context, q store.Queries, document Document, now time.Time) error {
	for _, preset := range document.Presets {
		id, err := upsertPreset(ctx, q, preset, now)
		if err != nil {
			return err
		}
		if err := q.SetPresetTLSMode(ctx, id, preset.tlsMode()); err != nil {
			return err
		}
		seen := map[string]struct{}{}
		for _, entry := range preset.Rules {
			key := entry.Kind + "\x00" + entry.Value
			if _, duplicate := seen[key]; duplicate {
				continue
			}
			seen[key] = struct{}{}
			if err := q.AddPresetRule(ctx, id, rule.Kind(entry.Kind), entry.Value, entry.Note, now); err != nil {
				return fmt.Errorf("preset %q: %w", preset.Name, err)
			}
		}
	}
	return nil
}

func upsertPreset(ctx context.Context, q store.Queries, preset Preset, now time.Time) (int64, error) {
	existing, err := q.PresetByName(ctx, preset.Name)
	if errors.Is(err, store.ErrNotFound) {
		return q.CreatePreset(ctx, preset.Name, preset.Description, now)
	}
	if err != nil {
		return 0, err
	}
	if err := q.UpdatePreset(ctx, existing.ID, preset.Name, preset.Description, now); err != nil {
		return 0, err
	}
	return existing.ID, q.ClearPresetRules(ctx, existing.ID)
}

// Export returns all presets as a document.
func Export(ctx context.Context, q store.Queries) (Document, error) {
	list, err := q.ListPresets(ctx)
	if err != nil {
		return Document{}, err
	}
	document := Document{Presets: make([]Preset, 0, len(list))}
	for _, preset := range list {
		entries, err := q.PresetRules(ctx, preset.ID)
		if err != nil {
			return Document{}, err
		}
		exported := Preset{Name: preset.Name, Description: preset.Description, NoTLSInspection: preset.NoBump,
			AlwaysTLSInspection: preset.ForceBump,
			Rules:               make([]Rule, 0, len(entries))}
		for _, entry := range entries {
			exported.Rules = append(exported.Rules, Rule{Kind: string(entry.Kind), Value: entry.Value, Note: entry.Note})
		}
		document.Presets = append(document.Presets, exported)
	}
	return document, nil
}

// Encode writes document in format.
func Encode(writer io.Writer, document Document, format Format) error {
	switch format {
	case JSON:
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(document)
	case YAML:
		encoder := yaml.NewEncoder(writer)
		encoder.SetIndent(2)
		if err := encoder.Encode(document); err != nil {
			return err
		}
		return encoder.Close()
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}
