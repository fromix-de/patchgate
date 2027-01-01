// Package locales holds the texts of patchGate. They are added to the texts
// of the core.
package locales

import (
	"embed"

	"github.com/fromix-de/libgate/i18n"
)

//go:embed *.json
var files embed.FS

// Texts returns the texts of a language, for output outside the web interface.
func Texts(catalog *i18n.Catalog) func(language string) func(key string, args ...any) string {
	return func(language string) func(string, ...any) string { return catalog.Translator(language).T }
}

// Load returns the texts of the core and patchGate, extended by the
// catalogs in extraDir if it is not empty. fallback is the language used
// for missing texts.
func Load(extraDir, fallback string) (*i18n.Catalog, error) {
	return i18n.Load(files, extraDir, fallback)
}
