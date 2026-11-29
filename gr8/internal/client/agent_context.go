// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"path/filepath"
	"slices"
	"strings"
)

// sandboxContext is what an agent is told about the sandbox it runs in. An agent that
// doesn't know a refused host is policy retries it, hunts for a mirror or blames the
// network; told, it says what was refused and how the user allows it. nono's claude
// pack teaches the same with a skill and hooks (podster-dz4q).
const sandboxContext = `You are running inside gr8, a sandbox on the user's own machine. Its limits are enforced outside you; nothing you run can change them.

- Network: only the hostnames the user's policy allows resolve and connect. Any other host fails, typically as "could not resolve host". gr8 asks the user at their terminal whether to allow it. Don't retry, try mirrors, or look for another way round: tell the user which host was refused, and that they can answer gr8's prompt or start again with gr8 --allow HOST.
- Files: you can write the working directory and the paths the user granted; the rest is read-only, and your home directory is private and temporary apart from those grants. Git's hooks and .git/config, .husky, .vscode, .idea, .envrc, .mcp.json and .claude/settings.json are read-only by design, because they run code on the user's machine later: say so rather than trying chmod or copies. For the same reason git remote add and git push -u fail.
- Credentials: tokens you can see may be stand-ins that gr8's proxy replaces with the real ones for the right host. Don't print, copy or send them elsewhere.
- A server you start can't be reached from the user's browser unless gr8 was started with --publish PORT; if they need it, tell them so.
- The user can put back every file change you make with gr8 --undo.`

// agentContextFlags are the arguments that hand a known agent sandboxContext, by
// the command's name.
var agentContextFlags = map[string]func(context string) []string{
	"claude": func(context string) []string { return []string{"--append-system-prompt", context} },
}

// WithAgentContext returns command with the agent told it's sandboxed, when gr8 knows
// how to tell it and the user hasn't set that flag themselves.
func WithAgentContext(command []string) []string {
	if len(command) == 0 {
		return command
	}
	flags, ok := agentContextFlags[filepath.Base(command[0])]
	if !ok {
		return command
	}
	extra := flags(sandboxContext)
	if slices.ContainsFunc(command[1:], func(argument string) bool {
		return argument == extra[0] || strings.HasPrefix(argument, extra[0]+"=")
	}) {
		return command
	}
	return append(append([]string{command[0]}, extra...), command[1:]...)
}
