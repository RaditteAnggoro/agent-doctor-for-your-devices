package scanner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/RaditteAnggoro/agent-doctor-for-your-devices/internal/core/findings"
	"github.com/RaditteAnggoro/agent-doctor-for-your-devices/internal/testkit"
)

func testScope(dir string) findings.Scope {
	return findings.Scope{Roots: []string{dir}, MaxFiles: 100, MaxDepth: 6, MaxBytes: 1 << 20}
}

func inventoryPaths(inv *Inventory) map[string]bool {
	paths := map[string]bool{}
	for _, e := range inv.Entries {
		paths[e.File.Path] = true
	}
	return paths
}

func TestWalkSkipsLinksProtectedAndExcluded(t *testing.T) {
	dir := testkit.Dir(t)
	keep := testkit.File(t, dir, "keep.txt", "keep")
	nested := testkit.File(t, filepath.Join(dir, "sub"), "nested.txt", "nested")
	testkit.File(t, filepath.Join(dir, ".ssh"), "id_ed25519", "synthetic secret")
	skipDir := filepath.Join(dir, "skip")
	testkit.File(t, skipDir, "skip.txt", "skip")
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(keep, link); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}

	scope := testScope(dir)
	scope.Exclusions = []string{skipDir}
	inv := Walk(context.Background(), scope)
	defer inv.Close()

	paths := inventoryPaths(inv)
	if !paths[keep] || !paths[nested] {
		t.Fatalf("regular files missing: %v", paths)
	}
	if paths[skipDir+string(os.PathSeparator)+"skip.txt"] {
		t.Fatal("excluded file was scanned")
	}
	if paths[link] {
		t.Fatal("symlink was scanned")
	}
	for path := range paths {
		if strings.Contains(path, ".ssh") {
			t.Fatalf("protected file was scanned: %q", path)
		}
	}
	if inv.Coverage.Status != "COMPLETED" {
		t.Fatalf("coverage = %q, warnings = %v", inv.Coverage.Status, inv.Warnings)
	}
	if inv.Coverage.Skipped == 0 {
		t.Fatal("skipped entries were not counted")
	}
}

func TestEntryOpenRevalidatesFile(t *testing.T) {
	dir := testkit.Dir(t)
	path := testkit.File(t, dir, "keep.txt", "keep")
	inv := Walk(context.Background(), testScope(dir))
	defer inv.Close()
	if len(inv.Entries) != 1 {
		t.Fatalf("entries = %d", len(inv.Entries))
	}
	entry := inv.Entries[0]
	f, err := entry.Open()
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4)
	if _, err := f.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if string(data) != "keep" {
		t.Fatalf("content = %q", data)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Open(); err == nil {
		t.Fatal("changed file was opened")
	}
}

func TestWalkBudgetsAndCancellation(t *testing.T) {
	t.Run("file budget", func(t *testing.T) {
		dir := testkit.Dir(t)
		testkit.File(t, dir, "a.txt", "a")
		testkit.File(t, dir, "b.txt", "b")
		scope := testScope(dir)
		scope.MaxFiles = 1
		inv := Walk(context.Background(), scope)
		defer inv.Close()
		if inv.Coverage.Status != "PARTIAL" || len(inv.Entries) != 1 {
			t.Fatalf("status = %q, entries = %d", inv.Coverage.Status, len(inv.Entries))
		}
		if !strings.Contains(strings.Join(inv.Warnings, " "), "entry budget") {
			t.Fatalf("warnings = %v", inv.Warnings)
		}
	})
	t.Run("depth limit", func(t *testing.T) {
		dir := testkit.Dir(t)
		rootFile := testkit.File(t, dir, "root.txt", "root")
		testkit.File(t, filepath.Join(dir, "sub"), "inner.txt", "inner")
		scope := testScope(dir)
		scope.MaxDepth = 0
		inv := Walk(context.Background(), scope)
		defer inv.Close()
		paths := inventoryPaths(inv)
		if !paths[rootFile] || len(paths) != 1 {
			t.Fatalf("paths = %v", paths)
		}
		if !strings.Contains(strings.Join(inv.Warnings, " "), "depth limit") {
			t.Fatalf("warnings = %v", inv.Warnings)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		dir := testkit.Dir(t)
		testkit.File(t, dir, "a.txt", "a")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		inv := Walk(ctx, testScope(dir))
		defer inv.Close()
		if inv.Coverage.Status != "CANCELLED" || len(inv.Entries) != 0 {
			t.Fatalf("status = %q, entries = %d", inv.Coverage.Status, len(inv.Entries))
		}
	})
	t.Run("inaccessible root", func(t *testing.T) {
		dir := testkit.Dir(t)
		missing := filepath.Join(dir, "missing")
		scope := testScope(dir)
		scope.Roots = []string{missing}
		inv := Walk(context.Background(), scope)
		defer inv.Close()
		if inv.Coverage.Status == "COMPLETED" || inv.Coverage.Inaccessible == 0 {
			t.Fatalf("status = %q, inaccessible = %d", inv.Coverage.Status, inv.Coverage.Inaccessible)
		}
	})
}
