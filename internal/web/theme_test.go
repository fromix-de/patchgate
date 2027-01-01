package web

import (
	"testing"

	"github.com/fromix-de/libgate/webui/themetest"
)

func TestColoursMeetWCAG(t *testing.T) { themetest.Check(t, Product(func() bool { return false })) }
