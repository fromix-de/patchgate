package shared

import (
	"github.com/fromix-de/libgate/sharedstate"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
)

// Product connects patchGate to the exchange of package pairstate.
type Product = sharedstate.Product[store.Queries, settings.Values, Content, *Content]

// New returns the product.
func New(db *store.Store, live *settings.Live, applier *policy.Applier, languages []string) Product {
	return Product{Store: db, Settings: live, Applier: applier, NotActivated: squidconf.ErrReconfigure, Languages: languages, Read: read}
}
