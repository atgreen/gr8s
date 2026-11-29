// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

// ProtectedInWorkspace are the paths in a writable directory that run code later on
// the host, outside any sandbox, so the command may read but not change them: git's
// hooks and config (core.hooksPath, filters and fsmonitor all name programs),
// husky's hooks, editors' tasks and settings, direnv's .envrc, and the agent
// configuration that starts MCP servers and hooks. Claude Code's sandbox and Codex
// protect the same.
var ProtectedInWorkspace = []string{
	".git/hooks", ".git/config", ".husky", ".vscode", ".idea", ".envrc",
	".mcp.json", ".claude/settings.json",
}

// pinnedInWorkspace are the directories holding protected paths, bound onto
// themselves so they become mount points: a mount point can't be renamed or
// removed, so the command can't move .git aside and write a copy without the
// protection.
var pinnedInWorkspace = []string{".git", ".claude"}
