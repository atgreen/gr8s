// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// homeCaches are where tools keep what they can fetch again; that the private home
// loses them is expected, so they aren't reported.
var homeCaches = []string{
	".cache", ".npm", ".cargo/registry", ".cargo/git", "go/pkg", ".local/share/uv",
	".bun/install/cache", ".pnpm-store", ".local/share/pnpm/store", ".gradle", ".m2/repository",
	".rustup/downloads", ".rustup/tmp", ".node-gyp", ".yarn", ".pki",
}

// lostGroup is a directory of the private home the command saved files in.
type lostGroup struct {
	dir   string // relative to home, as ".config/gh"
	files int
}

// lostInHome are the files the command saved in its private $HOME, grouped by the
// directory they're in two levels down, which went when it exited: a write there
// succeeds, so a setting the command saves is lost without a word (podster-gvz8).
// Granted paths are mounts from the host and skipped, as are the files copied back
// (kept) and caches.
func lostInHome(home string, kept []string) []lostGroup {
	var root syscall.Stat_t
	if syscall.Stat(home, &root) != nil {
		return nil
	}
	skip := map[string]bool{}
	for _, path := range kept {
		skip[path] = true
	}
	counts := map[string]int{}
	_ = filepath.WalkDir(home, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		relative, _ := filepath.Rel(home, path)
		if entry.IsDir() {
			if path == home {
				return nil
			}
			var stat syscall.Stat_t
			if syscall.Lstat(path, &stat) != nil || stat.Dev != root.Dev || isHomeCache(relative) {
				return filepath.SkipDir // a grant from the host, or a cache
			}
			return nil
		}
		var stat syscall.Stat_t
		if skip[path] || !entry.Type().IsRegular() || syscall.Lstat(path, &stat) != nil || stat.Dev != root.Dev {
			return nil // a granted file from the host, or a kept one
		}
		parts := strings.Split(relative, string(filepath.Separator))
		group := parts[0]
		if len(parts) > 2 {
			group = filepath.Join(parts[0], parts[1])
		} else if len(parts) == 2 {
			group = parts[0]
		}
		counts[group]++
		return nil
	})
	var groups []lostGroup
	for dir, files := range counts {
		groups = append(groups, lostGroup{dir, files})
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].dir < groups[j].dir })
	return groups
}

func isHomeCache(relative string) bool {
	for _, cache := range homeCaches {
		if relative == cache || strings.HasPrefix(relative, cache+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// reportLost tells what the command saved in its private home and lost, and how
// to keep it next time.
func reportLost(command string, groups []lostGroup) {
	if len(groups) == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "gr8: %s saved files in its private home, which went with it:\n", command)
	shown := groups
	if len(shown) > 6 {
		shown = shown[:6]
	}
	for _, group := range shown {
		files := "files"
		if group.files == 1 {
			files = "file"
		}
		fmt.Fprintf(os.Stderr, "gr8:   ~/%s (%d %s)\n", group.dir, group.files, files)
	}
	if len(groups) > len(shown) {
		fmt.Fprintf(os.Stderr, "gr8:   and %d more\n", len(groups)-len(shown))
	}
	fmt.Fprintf(os.Stderr, "gr8: to keep one next time, make it and grant it: mkdir -p ~/%s; gr8 --rw ~/%s %s\n",
		groups[0].dir, groups[0].dir, command)
}
