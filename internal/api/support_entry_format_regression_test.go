package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/journal"
)

func TestSupportEntryArchiveEnvelope(t *testing.T) {
	entry := journal.Entry{
		ID:     17,
		Time:   time.Date(2026, 3, 4, 9, 55, 30, 750_000_000, time.FixedZone("fixture", 3*3600+30*60)),
		Count:  4,
		Level:  "INFO",
		Source: "keenproxy",
	}
	data, err := json.Marshal(supportEntry(journal.System, entry, func(_, _ string) string { return "fixture" }))
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		ID    uint64 `json:"id"`
		Time  string `json:"time"`
		Count int    `json:"count"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.ID != 17 || envelope.Time != "2026-03-04T06:25:30Z" || envelope.Count != 4 {
		t.Errorf("archive envelope = %+v, want ID 17, UTC time 2026-03-04T06:25:30Z, count 4", envelope)
	}
}
