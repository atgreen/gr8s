// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestExpandHideMatchesNamesAtAnyDepthAndPathsFromTheDirectory(t *testing.T) {
	dir := t.TempDir()
	for _, file := range []string{".env", "api/.env.local", "certs/server.pem", "node_modules/x/.env",
		".git/.env", "secrets/a", "main.go"} {
		path := filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := ExpandHide(dir, []string{".env*", "*.pem", "secrets/", "missing/file"})
	want := []string{filepath.Join(dir, ".env"), filepath.Join(dir, "api/.env.local"),
		filepath.Join(dir, "certs/server.pem"), filepath.Join(dir, "secrets")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("hid %v, want %v", got, want)
	}
	if got := ExpandHide(dir, nil); got != nil {
		t.Errorf("no patterns hid %v", got)
	}
}
