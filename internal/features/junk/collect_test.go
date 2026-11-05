package junk

import (
	"fmt"
	"testing"
	"time"

	"github.com/RaditteAnggoro/agent-doctor-for-your-devices/internal/core/findings"
	"github.com/RaditteAnggoro/agent-doctor-for-your-devices/internal/core/scanner"
)

func inventory(coverage string, files ...findings.File) *scanner.Inventory {
	entries := make([]scanner.Entry, 0, len(files))
	for _, f := range files {
		entries = append(entries, scanner.Entry{File: f})
	}
	return &scanner.Inventory{Entries: entries, Coverage: findings.Coverage{Status: coverage}}
}

func TestCollectRequiresKnownCategoryAndAge(t *testing.T) {
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	old := now.Add(-31 * 24 * time.Hour)
	fresh := now.Add(-29 * 24 * time.Hour)
	future := now.Add(24 * time.Hour)
	inv := inventory("COMPLETED",
		findings.File{Path: "/synthetic/old.tmp", Modified: old, Size: 10},
		findings.File{Path: "/synthetic/fresh.tmp", Modified: fresh, Size: 10},
		findings.File{Path: "/synthetic/archive/old.log", Modified: old, Size: 20},
		findings.File{Path: "/synthetic/installers/old.dmg", Modified: old, Size: 30},
		findings.File{Path: "/synthetic/.cache/blob.bin", Modified: old, Size: 40},
		findings.File{Path: "/synthetic/notes.txt", Modified: old, Size: 50},
		findings.File{Path: "/synthetic/future.tmp", Modified: future, Size: 60},
	)
	r := Collect(inv, now)
	if r.Support != "SUPPORTED" {
		t.Fatalf("support = %q", r.Support)
	}
	want := []struct {
		path     string
		category string
	}{
		{"/synthetic/old.tmp", "temporary_file"},
		{"/synthetic/archive/old.log", "log"},
		{"/synthetic/installers/old.dmg", "installer"},
		{"/synthetic/.cache/blob.bin", "user_cache"},
	}
	if len(r.Findings) != len(want) {
		t.Fatalf("findings = %d, want %d", len(r.Findings), len(want))
	}
	for i, expected := range want {
		f := r.Findings[i]
		if f.ID != fmt.Sprintf("J-%06d", i+1) {
			t.Fatalf("finding %d ID = %q", i, f.ID)
		}
		if f.Junk == nil || f.Junk.Category != expected.category || f.Junk.File.Path != expected.path {
			t.Fatalf("finding %d = %+v", i, f.Junk)
		}
		if f.Confidence != "MEDIUM" || f.Recommendation != "INSPECT" || f.Risk != "MODERATE" {
			t.Fatalf("finding %d evidence policy changed: %+v", i, f)
		}
		if len(f.Paths) != 1 || f.Paths[0] != expected.path {
			t.Fatalf("finding %d paths = %v", i, f.Paths)
		}
		if f.PossibleConsequences == "" || f.ManualInspection == "" || f.WhyFlagged == "" {
			t.Fatalf("finding %d is missing review guidance", i)
		}
	}
}

func TestCollectMarksPartialCoverage(t *testing.T) {
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	inv := inventory("PARTIAL", findings.File{Path: "/synthetic/old.tmp", Modified: now.Add(-31 * 24 * time.Hour), Size: 1})
	r := Collect(inv, now)
	if r.Support != "PARTIAL" {
		t.Fatalf("support = %q", r.Support)
	}
}
