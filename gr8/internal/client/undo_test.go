// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestUndoPutsBackWhatARunChangedAndRedoRedoesIt(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	home, dir := t.TempDir(), t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		content, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "<missing>"
		}
		return string(content)
	}
	write("main.go", "v1")
	write("doomed.txt", "keep me")
	write("node_modules/dep.js", "dependency")
	ctx := context.Background()
	undo := NewUndo(dir, home)
	before, err := undo.Snapshot(ctx, "before")
	if err != nil {
		t.Fatal(err)
	}
	// The run edits, deletes and adds; it also changes an excluded file.
	write("main.go", "v2")
	os.Remove(filepath.Join(dir, "doomed.txt"))
	write("pkg/new.go", "new")
	write("node_modules/dep.js", "changed dependency")
	after, err := undo.Snapshot(ctx, "after")
	if err != nil {
		t.Fatal(err)
	}
	changed, err := undo.Changed(ctx, before, after)
	if err != nil || len(changed) != 3 {
		t.Fatalf("changed %v, %v", changed, err)
	}
	if err := undo.saveLastRun(runSnapshots{before, after}); err != nil {
		t.Fatal(err)
	}
	if err := UndoLastRun(dir, home, false); err != nil {
		t.Fatal(err)
	}
	if read("main.go") != "v1" || read("doomed.txt") != "keep me" || read("pkg/new.go") != "<missing>" {
		t.Errorf("after undo: %q %q %q", read("main.go"), read("doomed.txt"), read("pkg/new.go"))
	}
	if _, err := os.Stat(filepath.Join(dir, "pkg")); !os.IsNotExist(err) {
		t.Error("undo left the run's empty directory")
	}
	if read("node_modules/dep.js") != "changed dependency" {
		t.Error("undo touched an excluded file")
	}
	if err := UndoLastRun(dir, home, true); err != nil {
		t.Fatal(err)
	}
	if read("main.go") != "v2" || read("doomed.txt") != "<missing>" || read("pkg/new.go") != "new" {
		t.Errorf("after redo: %q %q %q", read("main.go"), read("doomed.txt"), read("pkg/new.go"))
	}
	// The snapshots live in home, never in the directory.
	if _, err := os.Stat(filepath.Join(dir, ".git")); !os.IsNotExist(err) {
		t.Error("undo made a .git in the directory")
	}
}

func TestUndoWithoutARunSaysSo(t *testing.T) {
	if err := UndoLastRun(t.TempDir(), t.TempDir(), false); err == nil {
		t.Error("undo with no run succeeded")
	}
}
