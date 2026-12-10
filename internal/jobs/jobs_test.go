package jobs

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

func TestRecordTLSEvents(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	now := time.Date(2026, 12, 8, 7, 0, 0, 0, time.UTC)
	expiring := tlscert.ModeStatus{Found: true, Cert: &tlscert.Certificate{NotAfter: now.Add(48 * time.Hour)}}
	states := []tlscert.State{
		{Switch: tlscert.Switch{Enabled: false}},                                                           // off: nothing
		{Switch: tlscert.Switch{Enabled: true}, ListenOK: false},                                           // no IP address
		{Switch: tlscert.Switch{Enabled: true}, ListenOK: true, Known: true},                               // no usable certificate
		{Switch: tlscert.Switch{Enabled: true}, ListenOK: true, Known: true, Active: true, Cert: expiring}, // expires
	}
	for _, state := range states {
		if err := recordTLSEvents(ctx, db.Q(), state, nil, now, 30*24*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if err := recordTLSEvents(ctx, db.Q(), states[0], errors.New("timeout"), now, time.Hour); err != nil {
		t.Fatal(err)
	}
	events, err := db.Q().SystemEvents(ctx, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, event := range events {
		got = append(got, event.Kind+"="+event.Detail)
	}
	want := "cert_helper=timeout,certificate=2026-12-10T07:00:00Z,tls_inactive=address,tls_inactive=certificate"
	if strings.Join(got, ",") != want {
		t.Errorf("events = %s", strings.Join(got, ","))
	}
}
