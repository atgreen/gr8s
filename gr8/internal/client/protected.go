// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"

	"github.com/atgreen/gr8s/gr8/internal/sandbox"
)

// protectedPresent are which of the paths the sandbox keeps read-only are in dir.
// Only a path that exists can be kept read-only, so one the command makes is noticed
// at the end of the run instead (podster-si8g).
func protectedPresent(dir string) map[string]bool {
	present := map[string]bool{}
	for _, name := range sandbox.ProtectedInWorkspace {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			present[name] = true
		}
	}
	return present
}

// protectedMade are the protected paths in dir that weren't there before.
func protectedMade(dir string, before map[string]bool) []string {
	var made []string
	for _, name := range sandbox.ProtectedInWorkspace {
		if !before[name] && protectedPresent(dir)[name] {
			made = append(made, name)
		}
	}
	return made
}
