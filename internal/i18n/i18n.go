// Package i18n provides translated user interface texts. Catalogs are JSON
// files named <language>.json that map keys to texts. Built-in catalogs are
// embedded; additional or overriding catalogs can be loaded from a directory
// and from modules.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
)

//go:embed locales/*.json
var builtin embed.FS

var languagePattern = regexp.MustCompile(`^[a-z]{2}(-[A-Z]{2})?$`)

// Catalog holds all languages.
type Catalog struct {
	messages map[string]map[string]string
	fallback string
}

// Load reads the embedded catalogs and, if extraDir is not empty, the
// catalogs in that directory. fallback is used for missing keys.
func Load(extraDir, fallback string) (*Catalog, error) {
	catalog := &Catalog{messages: map[string]map[string]string{}, fallback: fallback}
	locales, err := fs.Sub(builtin, "locales")
	if err != nil {
		return nil, fmt.Errorf("open embedded locales: %w", err)
	}
	if err := catalog.Merge(locales); err != nil {
		return nil, err
	}
	if extraDir != "" {
		if err := catalog.Merge(os.DirFS(extraDir)); err != nil {
			return nil, err
		}
	}
	if _, ok := catalog.messages[fallback]; !ok {
		return nil, fmt.Errorf("default language %q has no catalog", fallback)
	}
	return catalog, nil
}

// Merge adds all <language>.json files of files to the catalog. Existing
// keys are overwritten.
func (c *Catalog) Merge(files fs.FS) error {
	names, err := fs.Glob(files, "*.json")
	if err != nil {
		return fmt.Errorf("list catalogs: %w", err)
	}
	for _, name := range names {
		language := strings.TrimSuffix(path.Base(name), ".json")
		if !languagePattern.MatchString(language) {
			return fmt.Errorf("invalid catalog name %q", name)
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return fmt.Errorf("read catalog %s: %w", name, err)
		}
		var messages map[string]string
		if err := json.Unmarshal(data, &messages); err != nil {
			return fmt.Errorf("parse catalog %s: %w", name, err)
		}
		if c.messages[language] == nil {
			c.messages[language] = map[string]string{}
		}
		for key, text := range messages {
			c.messages[language][key] = text
		}
	}
	return nil
}

// Languages returns the available language codes, sorted.
func (c *Catalog) Languages() []string {
	languages := make([]string, 0, len(c.messages))
	for language := range c.messages {
		languages = append(languages, language)
	}
	sort.Strings(languages)
	return languages
}

// Has reports whether language is available.
func (c *Catalog) Has(language string) bool {
	_, ok := c.messages[language]
	return ok
}

// Keys returns the keys of language, sorted (used by tests).
func (c *Catalog) Keys(language string) []string {
	keys := make([]string, 0, len(c.messages[language]))
	for key := range c.messages[language] {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// Translator returns a translator for language, falling back to the
// default language for unknown languages.
func (c *Catalog) Translator(language string) Translator {
	if !c.Has(language) {
		language = c.fallback
	}
	return Translator{Language: language, messages: c.messages[language], fallback: c.messages[c.fallback]}
}

// Translator translates keys into one language.
type Translator struct {
	Language string
	messages map[string]string
	fallback map[string]string
}

// T returns the text for key. Arguments are applied with fmt.Sprintf.
// Unknown keys are returned unchanged so that they are visible in the UI.
func (t Translator) T(key string, args ...any) string {
	text, ok := t.messages[key]
	if !ok {
		text, ok = t.fallback[key]
	}
	if !ok {
		return key
	}
	if len(args) > 0 {
		return fmt.Sprintf(text, args...)
	}
	return text
}
