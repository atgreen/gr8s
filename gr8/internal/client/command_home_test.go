// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCommandInHome(t *testing.T) {
	home := t.TempDir()
	// Claude Code's installer: ~/.local/bin/claude links into ~/.local/share/claude/versions.
	versions := filepath.Join(home, ".local/share/claude/versions")
	bin := filepath.Join(home, ".local/bin")
	for _, directory := range []string{versions, bin} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(versions, "2.1.332"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(versions, "2.1.332"), filepath.Join(bin, "claude")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+"/usr/bin")
	if got := CommandInHome("claude", home); !reflect.DeepEqual(got, []string{bin, versions}) {
		t.Errorf("claude in home: %v", got)
	}
	// A command outside home, or one not found, needs nothing.
	if got := CommandInHome("sh", home); got != nil {
		t.Errorf("sh: %v", got)
	}
	if got := CommandInHome("no-such-command", home); got != nil {
		t.Errorf("missing: %v", got)
	}
	// A command directly in home would grant all of it, which undoes the private home.
	if err := os.WriteFile(filepath.Join(home, "tool"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := CommandInHome(filepath.Join(home, "tool"), home); got != nil {
		t.Errorf("a command in home itself: %v", got)
	}
}
