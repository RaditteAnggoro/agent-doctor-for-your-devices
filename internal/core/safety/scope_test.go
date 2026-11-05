package safety

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/RaditteAnggoro/agent-doctor-for-your-devices/internal/testkit"
)

func TestWithinAndExcluded(t *testing.T) {
	root := filepath.FromSlash("/synthetic/root")
	cases := []struct {
		name string
		root string
		path string
		want bool
	}{
		{"root itself", root, root, true},
		{"direct child", root, filepath.Join(root, "a"), true},
		{"nested child", root, filepath.Join(root, "a", "b"), true},
		{"prefix sibling", root, root + "ed", false},
		{"parent", root, filepath.Dir(root), false},
		{"traversal", root, filepath.Join(root, "..", "other"), false},
		{"relative path", root, "relative", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Within(tc.root, tc.path); got != tc.want {
				t.Fatalf("Within(%q, %q) = %v, want %v", tc.root, tc.path, got, tc.want)
			}
		})
	}
	if !Excluded(filepath.Join(root, "a", "b"), []string{filepath.Join(root, "a")}) {
		t.Fatal("path under an exclusion was not excluded")
	}
	if Excluded(filepath.Join(root, "other"), []string{filepath.Join(root, "a")}) {
		t.Fatal("sibling path was excluded")
	}
}

func TestProtectedClassifiesSensitiveAndSystemPaths(t *testing.T) {
	sep := string(os.PathSeparator)
	cases := []struct {
		path string
		want bool
	}{
		{filepath.Join("home", "u", ".ssh", "id_ed25519"), true},
		{filepath.Join("repo", ".git", "config"), true},
		{filepath.Join("home", "u", ".env.local"), true},
		{filepath.Join("home", "u", "server.pem"), true},
		{filepath.Join("home", "u", "notes.db"), true},
		{filepath.Join("home", "u", "OneDrive", "doc.txt"), true},
		{filepath.Join("Applications", "Synthetic.app"), true},
		{filepath.Join(sep, "usr", "bin", "tool"), true},
		{filepath.Join("home", "u", "notes.txt"), false},
		{filepath.Join("home", "u", "Downloads", "old.tmp"), false},
		{filepath.Join("home", "u", "Music", "track.mp3"), false},
	}
	for _, tc := range cases {
		if got := Protected(tc.path); got != tc.want {
			t.Errorf("Protected(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestRootAcceptsOnlySyntheticUserDirectory(t *testing.T) {
	dir := testkit.Dir(t)
	got, err := Root(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != dir {
		t.Fatalf("Root(%q) = %q", dir, got)
	}
	file := testkit.File(t, dir, "plain.txt", "synthetic")
	if _, err := Root(file); err == nil {
		t.Fatal("a regular file was accepted as a scan root")
	}
	volumeRoot := filepath.VolumeName(dir) + string(os.PathSeparator)
	if _, err := Root(volumeRoot); err == nil {
		t.Fatalf("whole-volume root %q was accepted", volumeRoot)
	}
	ssh := filepath.Join(dir, ".ssh", "nested")
	if err := os.MkdirAll(ssh, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := Root(ssh); err == nil {
		t.Fatal("protected path was accepted as a scan root")
	}
	traversal := filepath.ToSlash(dir) + "/../escape"
	if _, err := Root(traversal); err == nil {
		t.Fatal("parent traversal was accepted")
	}
}

func TestNoSymlinkRejectsLinkAndLinkAncestor(t *testing.T) {
	dir := testkit.Dir(t)
	file := testkit.File(t, dir, "plain.txt", "synthetic")
	if err := NoSymlink(file); err != nil {
		t.Fatalf("regular file rejected: %v", err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(file, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires a privilege on this Windows host")
		}
		t.Fatal(err)
	}
	if err := NoSymlink(link); err == nil {
		t.Fatal("symlink target was accepted")
	}
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	testkit.File(t, realDir, "inner.txt", "synthetic")
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("directory symlink creation requires a privilege on this Windows host")
		}
		t.Fatal(err)
	}
	if err := NoSymlink(filepath.Join(linkDir, "inner.txt")); err == nil {
		t.Fatal("symlinked ancestor was accepted")
	}
}
