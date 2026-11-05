package duplicates

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RaditteAnggoro/agent-doctor-for-your-devices/internal/core/findings"
	"github.com/RaditteAnggoro/agent-doctor-for-your-devices/internal/core/scanner"
	"github.com/RaditteAnggoro/agent-doctor-for-your-devices/internal/testkit"
)

func walkScope(t *testing.T, dir string) *scanner.Inventory {
	t.Helper()
	inv := scanner.Walk(context.Background(), findings.Scope{Roots: []string{dir}, MaxFiles: 100, MaxDepth: 4, MaxBytes: 1 << 20})
	t.Cleanup(inv.Close)
	return inv
}

func TestCollectFindsExactDuplicatesOnly(t *testing.T) {
	dir := testkit.Dir(t)
	a := testkit.File(t, dir, "a.txt", "same")
	b := testkit.File(t, dir, "b.txt", "diff")
	c := testkit.File(t, dir, "c.txt", "same")
	ctx := context.Background()
	r := Collect(ctx, walkScope(t, dir), 1<<20)
	if len(r.Findings) != 1 {
		t.Fatalf("findings = %d: %+v", len(r.Findings), r.Findings)
	}
	f := r.Findings[0]
	d := f.Duplicate
	if d == nil || d.MatchType != "EXACT_CONTENT" || d.HashAlgorithm != "SHA-256" || len(d.Digest) != 64 {
		t.Fatalf("duplicate evidence = %+v", d)
	}
	got := map[string]bool{}
	for _, m := range d.Members {
		got[m.Path] = true
	}
	if !got[a] || !got[c] || got[b] {
		t.Fatalf("members = %v", got)
	}
	if d.LogicalRedundantBytes != int64(len("same")) {
		t.Fatalf("redundant bytes = %d", d.LogicalRedundantBytes)
	}
	if d.SuggestedRetain != a {
		t.Fatalf("suggested retain = %q", d.SuggestedRetain)
	}
	if r.Coverage.BytesRead == 0 {
		t.Fatal("bytes read were not recorded")
	}
	if f.Confidence != "HIGH" || f.Recommendation != "INSPECT" {
		t.Fatalf("finding policy changed: %+v", f)
	}
	if !strings.Contains(d.BackupWarning, "Retain all files") {
		t.Fatalf("backup warning = %q", d.BackupWarning)
	}
}

func TestCollectIgnoresHardlinkedAlias(t *testing.T) {
	dir := testkit.Dir(t)
	a := testkit.File(t, dir, "a.txt", "same")
	b := filepath.Join(dir, "b.txt")
	if err := os.Link(a, b); err != nil {
		t.Skip("hardlinks unavailable on this filesystem")
	}
	r := Collect(context.Background(), walkScope(t, dir), 1<<20)
	if len(r.Findings) != 0 {
		t.Fatalf("hardlink alias reported as a duplicate: %+v", r.Findings)
	}
	if r.Coverage.Skipped == 0 {
		t.Fatal("hardlink alias was not counted as skipped")
	}
}

func TestCollectHonorsBudgetAndCancellation(t *testing.T) {
	dir := testkit.Dir(t)
	testkit.File(t, dir, "a.txt", "same")
	testkit.File(t, dir, "b.txt", "same")
	t.Run("byte budget", func(t *testing.T) {
		r := Collect(context.Background(), walkScope(t, dir), 1)
		if len(r.Findings) != 0 {
			t.Fatalf("findings = %+v", r.Findings)
		}
		if r.Support != "PARTIAL" || r.Coverage.Status != "PARTIAL" {
			t.Fatalf("support = %q, coverage = %q", r.Support, r.Coverage.Status)
		}
		if !strings.Contains(strings.Join(r.Warnings, " "), "byte budget") {
			t.Fatalf("warnings = %v", r.Warnings)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := Collect(ctx, walkScope(t, dir), 1<<20)
		if len(r.Findings) != 0 {
			t.Fatalf("findings = %+v", r.Findings)
		}
		if r.Coverage.Status != "CANCELLED" || r.Support != "PARTIAL" {
			t.Fatalf("coverage = %q, support = %q", r.Coverage.Status, r.Support)
		}
	})
	t.Run("partial inventory", func(t *testing.T) {
		inv := walkScope(t, dir)
		inv.Coverage.Status = "PARTIAL"
		r := Collect(context.Background(), inv, 1<<20)
		if r.Support != "PARTIAL" {
			t.Fatalf("support = %q", r.Support)
		}
	})
}
