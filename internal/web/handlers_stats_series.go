package web

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/fromix-de/patchgate/internal/store"
)

// statsSeries is the hourly timeline of the whole retention period. The
// statistics page loads it once and zooms and pans without further requests.
type statsSeries struct {
	// Start is the first hour in Unix seconds; value i belongs to Start+i*3600.
	Start   int64   `json:"start"`
	Allowed []int64 `json:"allowed"`
	Denied  []int64 `json:"denied"`
	// Offsets lists [Unix seconds, UTC offset in seconds] from which an offset
	// of the configured time zone applies, oldest first. The browser cannot
	// know the zone when it is configured as "Local".
	Offsets [][2]int64 `json:"offsets"`
	// RetentionHours is the longest period the page may request.
	RetentionHours int `json:"retention_hours"`
}

// handleStatsSeries sends the hourly timeline as JSON.
func (s *Server) handleStatsSeries(w http.ResponseWriter, r *http.Request) {
	retention := s.conf().Stats.RetentionDays
	end := s.now().Truncate(time.Hour).Add(time.Hour)
	start := end.AddDate(0, 0, -retention)
	hours, err := s.store.Q().Timeline(r.Context(), start, end)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	series := buildSeries(start, end, hours, s.renderer.location())
	series.RetentionHours = int(end.Sub(start) / time.Hour)
	body, err := json.Marshal(series)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write(body); err != nil {
		s.logger.Warn("sending stats series failed", "error", err)
	}
}

// buildSeries places the hours of [start, end) into dense arrays and lists
// the UTC offsets of location in that period.
func buildSeries(start, end time.Time, hours []store.HourCount, location *time.Location) statsSeries {
	length := int(end.Sub(start) / time.Hour)
	series := statsSeries{Start: start.Unix(), Allowed: make([]int64, length), Denied: make([]int64, length)}
	for _, hour := range hours {
		index := int(hour.Hour.Sub(start) / time.Hour)
		if index >= 0 && index < length {
			series.Allowed[index] += hour.Allowed
			series.Denied[index] += hour.Denied
		}
	}
	for at := start; at.Before(end); at = at.Add(time.Hour) {
		_, seconds := at.In(location).Zone()
		offset := int64(seconds)
		if count := len(series.Offsets); count == 0 || series.Offsets[count-1][1] != offset {
			series.Offsets = append(series.Offsets, [2]int64{at.Unix(), offset})
		}
	}
	return series
}
