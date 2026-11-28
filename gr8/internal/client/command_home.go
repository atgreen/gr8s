// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// CommandInHome is what a command installed in home needs to be found and run in a
// sandbox, whose home is private: the directory it is found in on PATH, and the one
// its symlink resolves to. Claude Code's installer puts it at ~/.local/bin/claude,
// a link into ~/.local/share/claude/versions; npm's links into the package's own
// directory. Without them gr8 claude said "command not found". Empty for a command
// outside home, which the sandbox already sees.
func CommandInHome(command, home string) []string {
	path, err := exec.LookPath(command)
	if err != nil {
		return nil
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil
	}
	var directories []string
	add := func(file string) {
		directory := filepath.Dir(file)
		if inside(directory, home) && !slices.Contains(directories, directory) {
			directories = append(directories, directory)
		}
	}
	add(path)
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		add(resolved)
	}
	return directories
}

// inside reports whether path is below home. Home itself doesn't count: granting all
// of it would undo the private home.
func inside(path, home string) bool {
	relative, err := filepath.Rel(home, path)
	return err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, "../")
}
