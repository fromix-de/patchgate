package store

import (
	"context"
	"testing"
	"time"
)

func TestSystemEventsAreSummedUp(t *testing.T) {
	ctx := context.Background()
	q := openTestStore(t).Q()
	start := time.Date(2026, 12, 8, 6, 10, 0, 0, time.UTC)
	for _, at := range []time.Time{start, start.Add(20 * time.Minute), start.Add(2 * time.Hour)} {
		if err := q.RecordSystemEvent(ctx, EventSquidConfig, "parse failed", at); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.RecordSystemEvent(ctx, EventCertHelper, "timeout", start.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	events, err := q.SystemEvents(ctx, start.Add(-24*time.Hour), start.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Count != 3 || !events[0].FirstAt.Equal(start) || !events[0].LastAt.Equal(start.Add(2*time.Hour)) {
		t.Fatalf("events = %+v", events)
	}
	removed, err := q.DeleteSystemEventsBefore(ctx, start.Add(-time.Hour))
	if err != nil || removed != 1 {
		t.Fatalf("removed %d, %v", removed, err)
	}
}
