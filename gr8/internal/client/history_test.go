// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHistoryChainsRunsAndCatchesAChangedOrMissingOne(t *testing.T) {
	home := t.TempDir()
	start := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	for i, command := range []string{"claude", "curl", "npm"} {
		record := RunRecord{Start: start.Add(time.Duration(i) * time.Hour), End: start.Add(time.Duration(i)*time.Hour + time.Minute),
			Dir: "/home/u/project", Command: []string{command}, Pod: "gr8-" + command,
			Reached: map[string]int{"api.anthropic.com": i + 1}, Refused: map[string]int{"pypi.org": 1},
			Changed: []string{"README"}}
		if err := appendHistory(home, record); err != nil {
			t.Fatal(err)
		}
	}
	records, err := ReadHistory(home)
	if err != nil || len(records) != 3 || records[2].Command[0] != "npm" || records[1].Reached["api.anthropic.com"] != 2 {
		t.Fatalf("read %d records, %v", len(records), err)
	}
	var out bytes.Buffer
	PrintHistory(&out, records, 2)
	if text := out.String(); strings.Contains(text, "claude") || !strings.Contains(text, "reached api.anthropic.com (3)") ||
		!strings.Contains(text, "refused pypi.org (1)") || !strings.Contains(text, "changed README") {
		t.Errorf("printed:\n%s", text)
	}
	path := historyPath(home)
	raw, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(raw), "\n")
	// One run's record changed: what it reached.
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `"api.anthropic.com":2`, `"api.anthropic.com":9`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHistory(home); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("a changed record went unnoticed: %v", err)
	}
	// One run's record taken out.
	if err := os.WriteFile(path, []byte(lines[0]+lines[2]), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHistory(home); err == nil {
		t.Error("a missing record went unnoticed")
	}
	if records, err := ReadHistory(t.TempDir()); records != nil || err != nil {
		t.Errorf("no history: %v %v", records, err)
	}
}
