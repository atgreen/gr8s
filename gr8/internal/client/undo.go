// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Undo keeps snapshots of a working directory in a git repository of gr8's own,
// outside it and out of the sandbox's reach, so the changes a run made can be put
// back (podster-juq8). It follows the directory's .gitignore files, and leaves out
// the build output and dependencies that tend to be large.
type Undo struct {
	dir    string // the working directory
	gitDir string // ~/.local/state/gr8/undo/HASH.git
}

// undoExcluded are left out of every snapshot, besides what .gitignore names.
var undoExcluded = []string{"node_modules/", "target/", ".venv/", "venv/", "__pycache__/",
	".next/", "dist/", "build/", ".gradle/", ".cache/", "*.pyc", "*.o"}

// NewUndo returns the undo store for dir, under home's ~/.local/state/gr8.
func NewUndo(dir, home string) *Undo {
	sum := sha256.Sum256([]byte(dir))
	return &Undo{dir: dir, gitDir: filepath.Join(home, ".local", "state", "gr8", "undo", hex.EncodeToString(sum[:8])+".git")}
}

func (undo *Undo) git(ctx context.Context, arguments ...string) (string, error) {
	command := exec.CommandContext(ctx, "git", append([]string{
		"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false",
		"-c", "user.name=gr8", "-c", "user.email=gr8@localhost", "-c", "core.autocrlf=false",
		"-c", "core.safecrlf=false"}, arguments...)...)
	command.Dir = undo.dir
	command.Env = append(os.Environ(), "GIT_DIR="+undo.gitDir, "GIT_WORK_TREE="+undo.dir,
		"GIT_INDEX_FILE="+filepath.Join(undo.gitDir, "gr8-index"), "GIT_OPTIONAL_LOCKS=0")
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		return "", fmt.Errorf("git %s: %v: %s", arguments[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

func (undo *Undo) init(ctx context.Context) error {
	if _, err := os.Stat(filepath.Join(undo.gitDir, "HEAD")); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(undo.gitDir), 0o700); err != nil {
		return err
	}
	// Its own repository, which init makes without the work tree the others use.
	if out, err := exec.CommandContext(ctx, "git", "init", "-q", "--bare", undo.gitDir).CombinedOutput(); err != nil {
		return fmt.Errorf("git init: %v: %s", err, strings.TrimSpace(string(out)))
	}
	exclude := filepath.Join(undo.gitDir, "info", "exclude")
	if err := os.MkdirAll(filepath.Dir(exclude), 0o700); err != nil {
		return err
	}
	return os.WriteFile(exclude, []byte(strings.Join(undoExcluded, "\n")+"\n"), 0o600)
}

// Snapshot records the directory as it is now and returns the snapshot.
func (undo *Undo) Snapshot(ctx context.Context, label string) (string, error) {
	if err := undo.init(ctx); err != nil {
		return "", err
	}
	if _, err := undo.git(ctx, "add", "-A", "--", "."); err != nil {
		return "", err
	}
	tree, err := undo.git(ctx, "write-tree")
	if err != nil {
		return "", err
	}
	arguments := []string{"commit-tree", tree, "-m", label}
	if previous, err := undo.git(ctx, "rev-parse", "-q", "--verify", "refs/gr8/snapshots"); err == nil && previous != "" {
		arguments = append(arguments, "-p", previous)
	}
	commit, err := undo.git(ctx, arguments...)
	if err != nil {
		return "", err
	}
	_, err = undo.git(ctx, "update-ref", "refs/gr8/snapshots", commit)
	return commit, err
}

// Changed are the paths that differ between two snapshots.
func (undo *Undo) Changed(ctx context.Context, from, to string) ([]string, error) {
	out, err := undo.git(ctx, "diff", "--name-only", "--no-renames", from, to)
	if err != nil || out == "" {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}

// Restore makes the directory's snapshotted files as they were in target: changed
// and deleted ones are written back, and ones made since are removed. Files no
// snapshot holds, such as ignored ones, are left alone. It snapshots the directory
// first and returns that, so a restore can itself be put back.
func (undo *Undo) Restore(ctx context.Context, target string) (string, []string, error) {
	current, err := undo.Snapshot(ctx, "before restoring "+target)
	if err != nil {
		return "", nil, err
	}
	changed, err := undo.Changed(ctx, target, current)
	if err != nil || len(changed) == 0 {
		return current, nil, err
	}
	present, err := undo.git(ctx, "ls-tree", "-r", "--name-only", target, "--")
	if err != nil {
		return current, nil, err
	}
	inTarget := map[string]bool{}
	for _, path := range strings.Split(present, "\n") {
		inTarget[path] = true
	}
	if _, err := undo.git(ctx, "read-tree", target); err != nil {
		return current, nil, err
	}
	var write []string
	for _, path := range changed {
		if inTarget[path] {
			write = append(write, path)
			continue
		}
		full := filepath.Join(undo.dir, path)
		if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
			return current, nil, err
		}
		removeEmptyParents(filepath.Dir(full), undo.dir)
	}
	if len(write) > 0 {
		if _, err := undo.git(ctx, append([]string{"checkout-index", "-f", "--"}, write...)...); err != nil {
			return current, nil, err
		}
	}
	return current, changed, nil
}

func removeEmptyParents(directory, root string) {
	for directory != root && inside(directory, root) {
		if os.Remove(directory) != nil {
			return
		}
		directory = filepath.Dir(directory)
	}
}

// runSnapshots are the snapshots taken around the last run in a directory, which
// --undo and --redo go between.
type runSnapshots struct{ Before, After string }

func (undo *Undo) lastRunFile() string { return filepath.Join(undo.gitDir, "gr8-last-run") }

func (undo *Undo) saveLastRun(run runSnapshots) error {
	return os.WriteFile(undo.lastRunFile(), []byte(run.Before+" "+run.After+"\n"), 0o600)
}

func (undo *Undo) lastRun() (runSnapshots, error) {
	raw, err := os.ReadFile(undo.lastRunFile())
	if err != nil {
		return runSnapshots{}, errors.New("no gr8 run here to undo")
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return runSnapshots{}, errors.New("no gr8 run here to undo")
	}
	return runSnapshots{fields[0], fields[1]}, nil
}

// undoTimeout bounds a snapshot, so a huge directory delays a run by no more.
const undoTimeout = 30 * time.Second

// reportUndo snapshots the directory after a run and, when the run changed it, says
// so and how to put it back.
func reportUndo(ctx context.Context, undo *Undo, before, command string, logf func(string, ...any)) []string {
	ctx, cancel := context.WithTimeout(ctx, undoTimeout)
	defer cancel()
	after, err := undo.Snapshot(ctx, "after "+command)
	if err != nil {
		logf("no undo for this run: %v", err)
		return nil
	}
	changed, err := undo.Changed(ctx, before, after)
	if err != nil || len(changed) == 0 {
		return nil
	}
	if err := undo.saveLastRun(runSnapshots{before, after}); err != nil {
		logf("no undo for this run: %v", err)
		return changed
	}
	files := "files"
	if len(changed) == 1 {
		files = "file"
	}
	fmt.Fprintf(os.Stderr, "gr8: %s changed %d %s here; gr8 --undo puts them back\n", command, len(changed), files)
	return changed
}

// UndoLastRun puts dir back as it was before the last gr8 run there, or with redo,
// as that run left it. It says what it changed.
func UndoLastRun(dir, home string, redo bool) error {
	undo := NewUndo(dir, home)
	run, err := undo.lastRun()
	if err != nil {
		return err
	}
	target, verb := run.Before, "put back"
	if redo {
		target, verb = run.After, "redid"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*undoTimeout)
	defer cancel()
	_, changed, err := undo.Restore(ctx, target)
	if err != nil {
		return err
	}
	for _, path := range changed {
		fmt.Fprintf(os.Stderr, "gr8:   %s\n", path)
	}
	fmt.Fprintf(os.Stderr, "gr8: %s %d files\n", verb, len(changed))
	return nil
}
