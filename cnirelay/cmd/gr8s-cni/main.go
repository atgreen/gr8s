// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

// gr8s-cni is the CNI plugin containerd runs for every Pod sandbox. It only relays
// the request to the gr8s agent's socket, so it is a small static binary rather
// than the whole gr8s image (podster-49v7).
package main

import (
	"os"

	"github.com/atgreen/gr8s/cnirelay/internal/relay"
)

func main() {
	os.Exit(relay.Main(os.Stdin, os.Stdout, os.Getenv))
}
