// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestProtectedPathsPinTheirDirectoriesAndCoverASharedGitDir(t *testing.T) {
	root := t.TempDir()
	for _, directory := range []string{"work/.git/hooks", "work/.claude", "shared/objects", "shared/hooks"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"work/.git/config", "shared/HEAD", "shared/config"} {
		if err := os.WriteFile(filepath.Join(root, file), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := protectedPaths(root, Config{Cwd: "/work", ReadWrite: []string{"/shared", "/missing"}})
	pinned, readOnly := map[string]bool{}, map[string]bool{}
	for _, protection := range got {
		if protection.readOnly {
			readOnly[protection.path] = true
		} else {
			pinned[protection.path] = true
		}
	}
	if !reflect.DeepEqual(pinned, map[string]bool{"/work/.git": true, "/work/.claude": true}) {
		t.Errorf("pinned %v", pinned)
	}
	for _, path := range []string{"/work/.git/hooks", "/work/.git/config", "/work/.envrc", "/work/.mcp.json",
		"/work/.claude/settings.json", "/shared/hooks", "/shared/config"} {
		if !readOnly[path] {
			t.Errorf("%s isn't read-only", path)
		}
	}
	if readOnly["/missing/.git/hooks"] {
		t.Error("a missing grant was protected")
	}
}
