// Package entitlement decides which optional features may be used.
//
// The product currently ships without licensing, so Unlimited allows every
// feature. All feature checks go through the Checker interface so that a
// license based implementation can be added later without touching callers.
package entitlement

// Feature identifies an optional capability, for example a module.
type Feature string

// ModuleFeature returns the feature that guards the module with the given name.
func ModuleFeature(moduleName string) Feature {
	return Feature("module." + moduleName)
}

// Checker reports whether a feature is available.
type Checker interface {
	Allows(feature Feature) bool
}

// Unlimited allows every feature.
type Unlimited struct{}

// Allows always returns true.
func (Unlimited) Allows(Feature) bool { return true }
