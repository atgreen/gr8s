// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
)

// hideScanLimit bounds the walk for patterns without a slash, so a huge tree
// delays a run by little.
const hideScanLimit = 50000

// ExpandHide turns --hide and a policy's hide patterns into the existing paths they
// name under dir, as the sandbox sees them (podster-biu5). A pattern with a slash
// is a path or glob from dir (or absolute); one without, such as .env* or *.pem,
// matches a name at any depth, as in .gitignore, skipping .git and node_modules.
func ExpandHide(dir string, patterns []string) []string {
	var paths []string
	add := func(path string) {
		if !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	var anyDepth []string
	for _, pattern := range patterns {
		if !strings.Contains(pattern, "/") {
			anyDepth = append(anyDepth, pattern)
			continue
		}
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(dir, pattern)
		}
		matches, _ := filepath.Glob(pattern)
		for _, match := range matches {
			add(match)
		}
	}
	if len(anyDepth) > 0 {
		seen := 0
		_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if seen++; seen > hideScanLimit {
				return filepath.SkipAll
			}
			name := entry.Name()
			if entry.IsDir() && path != dir && (name == ".git" || name == "node_modules") {
				return filepath.SkipDir
			}
			for _, pattern := range anyDepth {
				if matched, _ := filepath.Match(pattern, name); matched && path != dir {
					add(path)
					if entry.IsDir() {
						return filepath.SkipDir
					}
					break
				}
			}
			return nil
		})
	}
	slices.Sort(paths)
	return paths
}
