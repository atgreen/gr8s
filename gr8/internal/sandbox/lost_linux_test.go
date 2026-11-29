// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLostInHomeGroupsWhatWentAndLeavesCachesAndKeptFilesOut(t *testing.T) {
	home := t.TempDir()
	for _, file := range []string{".config/gh/hosts.yml", ".config/gh/config.yml", ".bashrc_local",
		".cache/pip/x", ".npm/_cacache/y", ".local/share/uv/z", ".claude.json"} {
		path := filepath.Join(home, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := lostInHome(home, []string{filepath.Join(home, ".claude.json")})
	want := []lostGroup{{".bashrc_local", 1}, {".config/gh", 2}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("lost %v, want %v", got, want)
	}
	if lostInHome(filepath.Join(home, "missing"), nil) != nil {
		t.Error("a missing home reported files")
	}
}
