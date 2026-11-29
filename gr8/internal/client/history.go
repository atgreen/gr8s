// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// RunRecord is what one gr8 run did, kept in ~/.local/state/gr8/history.jsonl, out
// of the sandbox's reach (podster-vtvm). Each record holds the SHA-256 of the line
// before it, so a record changed or taken out breaks the chain gr8
// --history-verify checks.
type RunRecord struct {
	Start   time.Time      `json:"start"`
	End     time.Time      `json:"end"`
	Dir     string         `json:"dir"`
	Command []string       `json:"command"`
	Exit    int            `json:"exit"`
	Pod     string         `json:"pod"`
	Reached map[string]int `json:"reached,omitempty"` // host: connections
	Refused map[string]int `json:"refused,omitempty"` // host: refusals
	Changed []string       `json:"changed,omitempty"` // files, relative to Dir
	Prev    string         `json:"prev"`
}

func historyPath(home string) string {
	return filepath.Join(home, ".local", "state", "gr8", "history.jsonl")
}

// appendHistory adds record to home's history, chained to the last line.
func appendHistory(home string, record RunRecord) error {
	path := historyPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	last, err := lastLine(file)
	if err != nil {
		return err
	}
	record.Prev = lineHash(last)
	line, err := json.Marshal(record)
	if err != nil {
		return err
	}
	_, err = file.Write(append(line, '\n'))
	return err
}

func lineHash(line []byte) string {
	if len(line) == 0 {
		return ""
	}
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

func lastLine(file *os.File) ([]byte, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var last []byte
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		last = append(last[:0], scanner.Bytes()...)
	}
	return last, scanner.Err()
}

// ReadHistory returns home's run records, oldest first, and whether the chain holds:
// the line of the first record it doesn't is returned in the error.
func ReadHistory(home string) ([]RunRecord, error) {
	raw, err := os.ReadFile(historyPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records []RunRecord
	previous := ""
	for number, line := range bytes.Split(bytes.TrimRight(raw, "\n"), []byte("\n")) {
		var record RunRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return records, fmt.Errorf("line %d isn't a run record: %w", number+1, err)
		}
		if record.Prev != previous {
			return records, fmt.Errorf("line %d doesn't follow the one before it: the history was changed", number+1)
		}
		previous = lineHash(line)
		records = append(records, record)
	}
	return records, nil
}

// PrintHistory writes the last count records, newest last.
func PrintHistory(out io.Writer, records []RunRecord, count int) {
	if len(records) > count {
		records = records[len(records)-count:]
	}
	for _, record := range records {
		command := strings.Join(record.Command, " ")
		if len(command) > 60 {
			command = command[:57] + "..."
		}
		fmt.Fprintf(out, "%s  %-60s  exit %d, %s\n", record.Start.Local().Format("2006-01-02 15:04"), command,
			record.Exit, record.End.Sub(record.Start).Round(time.Second))
		fmt.Fprintf(out, "    in %s\n", record.Dir)
		if len(record.Reached) > 0 {
			fmt.Fprintf(out, "    reached %s\n", countedHosts(record.Reached))
		}
		if len(record.Refused) > 0 {
			fmt.Fprintf(out, "    refused %s\n", countedHosts(record.Refused))
		}
		if len(record.Changed) > 0 {
			shown := record.Changed
			if len(shown) > 8 {
				shown = append(append([]string{}, shown[:8]...), fmt.Sprintf("and %d more", len(record.Changed)-8))
			}
			fmt.Fprintf(out, "    changed %s\n", strings.Join(shown, ", "))
		}
	}
}

func countedHosts(counts map[string]int) string {
	hosts := make([]string, 0, len(counts))
	for host := range counts {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for i, host := range hosts {
		hosts[i] = fmt.Sprintf("%s (%d)", host, counts[host])
	}
	return strings.Join(hosts, ", ")
}
