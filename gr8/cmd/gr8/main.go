// gr8 runs a command as though directly, but in a sandboxed Pod on the
// local gr8s node: subject to NetworkPolicy, visible in the dashboard, and
// confined by Landlock to the working directory.
//
//	gr8 [flags] COMMAND [ARG...]
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/atgreen/gr8s/gr8/internal/client"
	"github.com/atgreen/gr8s/gr8/internal/sandbox"
)

type stringList []string

func (list *stringList) String() string     { return fmt.Sprint(*list) }
func (list *stringList) Set(s string) error { *list = append(*list, s); return nil }

func main() {
	// The Pod runs this same binary: "hold" as the container's process, and
	// "launch" then "enter" and "confine" around the command, each after
	// --internal, so no command of those names is ever mistaken for one.
	if len(os.Args) > 2 && os.Args[1] == sandbox.Internal {
		switch os.Args[2] {
		case "hold":
			os.Exit(sandbox.Hold())
		case "launch":
			os.Exit(sandbox.Launch(os.Args[3:]))
		case "enter":
			os.Exit(sandbox.Enter(client.HostRoot, os.Args[3:]))
		case "confine":
			os.Exit(sandbox.Confine(os.Args[3:]))
		case "attach":
			os.Exit(sandbox.Attach(os.Args[3:]))
		}
		fmt.Fprintf(os.Stderr, "gr8: no internal mode %q\n", os.Args[2])
		os.Exit(sandbox.ExitCannotRun)
	}
	os.Exit(run())
}

func run() int {
	var options client.Options
	var readOnly, readWrite, env, allow, publishes, hides stringList
	var login, logout string
	var logins, setup, sessions, undo, redo, history, historyVerify bool
	var attach string
	flags := flag.NewFlagSet("gr8", flag.ExitOnError)
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "usage: gr8 [flags] COMMAND [ARG...]\n\n"+
			"Run COMMAND in a sandboxed Pod on this host's gr8s node. It sees the host's\n"+
			"files, may write only the working directory, may reach only the hostnames a\n"+
			"ClusterNetworkPolicy or --allow permits, and gets the Wayland display, audio\n"+
			"and GPU.\n\n")
		flags.PrintDefaults()
	}
	flags.StringVar(&options.Kubeconfig, "kubeconfig", "", "kubeconfig file (default: $KUBECONFIG, then ~/.config/gr8/kubeconfig, then ~/.kube/config)")
	flags.BoolVar(&setup, "setup", false, "get your gr8 credential from this machine's gr8s node, starting it with sudo if it isn't running, then run COMMAND if given")
	flags.StringVar(&options.Node, "node", "", "node to run on (default: the node with this host's address)")
	flags.StringVar(&options.Namespace, "namespace", "", "namespace for the Pod (default: the kubeconfig's when it is gr8 or gr8-*, else gr8)")
	flags.StringVar(&options.Image, "image", "registry.k8s.io/pause:3.10", "container image (its files are not used)")
	flags.BoolVar(&options.Keep, "keep", false, "keep the Pod after the command exits")
	flags.BoolVar(&options.NoDisplay, "no-display", false, "withhold the Wayland display")
	flags.BoolVar(&options.NoAudio, "no-audio", false, "withhold audio (and the microphone)")
	flags.BoolVar(&options.NoGPU, "no-gpu", false, "withhold the GPU render nodes")
	flags.StringVar(&options.Policy, "policy", "", "the policy `FILE`, or a name in ~/.config/gr8/policies (default: the command's own)")
	flags.StringVar(&options.CPU, "cpu", "", "the command's CPUs, e.g. 4 or 500m (default: 1, up to half the node's)")
	flags.StringVar(&options.Memory, "memory", "", "the command's memory, e.g. 8Gi (default: 1Gi, up to half the node's)")
	flags.BoolVar(&options.Verbose, "v", false, "report the Pod gr8 creates")
	flags.StringVar(&login, "login", "", "move the `NAME`d login (claude, or one in ~/.config/gr8/logins.yaml) into the cluster")
	flags.StringVar(&logout, "logout", "", "remove the `NAME`d login from the cluster")
	flags.BoolVar(&logins, "logins", false, "list the logins gr8 knows and which are stored")
	flags.StringVar(&attach, "attach", "", "come back to the running command in the run `POD` (see --sessions)")
	flags.BoolVar(&sessions, "sessions", false, "list your runs, which --attach comes back to")
	flags.BoolVar(&undo, "undo", false, "put this directory back as it was before the last gr8 run in it")
	flags.BoolVar(&history, "history", false, "list your last gr8 runs: what each reached, was refused and changed")
	flags.BoolVar(&historyVerify, "history-verify", false, "check that your run history is as gr8 wrote it")
	flags.BoolVar(&redo, "redo", false, "put back what the last gr8 run here changed, after --undo")
	flags.Var(&readOnly, "ro", "also allow reading `PATH` (repeatable)")
	flags.Var(&readWrite, "rw", "also allow writing `PATH` (repeatable)")
	flags.Var(&allow, "allow", "also allow reaching `HOSTNAME` (repeatable; *.example.com for subdomains)")
	flags.Var(&hides, "hide", "show the command `PATH` (or a pattern, such as .env* or *.pem at any depth) empty and read-only (repeatable)")
	flags.Var(&publishes, "publish", "serve the sandbox's `PORT`, or HOST:SANDBOX, on this machine's 127.0.0.1 (repeatable)")
	flags.Var(&env, "env", "also pass environment variable `NAME` (repeatable)")
	_ = flags.Parse(os.Args[1:])
	if history || historyVerify {
		// The history is gr8's own, on this host: no cluster needed.
		home, _ := os.UserHomeDir()
		records, err := client.ReadHistory(home)
		if history {
			client.PrintHistory(os.Stdout, records, 20)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8: %v\n", err)
			return 1
		}
		if historyVerify {
			fmt.Printf("gr8: the history's %d runs are as gr8 wrote them\n", len(records))
		}
		return 0
	}
	if undo || redo {
		// Snapshots are gr8's own, on this host: no cluster needed.
		dir, _ := os.Getwd()
		home, _ := os.UserHomeDir()
		if err := client.UndoLastRun(dir, home, redo); err != nil {
			fmt.Fprintf(os.Stderr, "gr8: %v\n", err)
			return 1
		}
		return 0
	}
	// With no kubeconfig at all, set this machine up rather than fail: installing gr8
	// asked for it. Setup makes it a node only when it isn't one already.
	home, _ := os.UserHomeDir()
	if !setup && client.NeedsSetup(options.Kubeconfig, os.Getenv, home) {
		setup = true
	}
	if setup {
		if err := client.Setup(home); err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --setup: %v\n", err)
			return 1
		}
		if flags.NArg() == 0 && login == "" && logout == "" && !logins && attach == "" && !sessions {
			return 0
		}
	}
	if options.Namespace == "" {
		options.Namespace = client.DefaultNamespace(options.Kubeconfig)
	}
	switch {
	case login != "":
		if err := client.StoreLogin(options.Kubeconfig, options.Namespace, login); err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --login %s: %v\n", login, err)
			return 1
		}
		fmt.Printf("gr8: %s's login is in the cluster; sandboxed runs of it hold stand-in tokens\n", login)
		return 0
	case logout != "":
		if err := client.RemoveLogin(options.Kubeconfig, options.Namespace, logout); err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --logout %s: %v\n", logout, err)
			return 1
		}
		fmt.Printf("gr8: %s's login is gone from the cluster (its own file on this host is untouched)\n", logout)
		return 0
	case attach != "":
		status, err := client.Attach(options.Kubeconfig, options.Namespace, attach)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --attach %s: %v\n", attach, err)
			return sandbox.ExitCannotRun
		}
		return status
	case sessions:
		lines, err := client.Sessions(options.Kubeconfig, options.Namespace)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --sessions: %v\n", err)
			return 1
		}
		for _, line := range lines {
			fmt.Println(line)
		}
		return 0
	case logins:
		lines, err := client.ListLogins(options.Kubeconfig, options.Namespace)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --logins: %v\n", err)
			return 1
		}
		for _, line := range lines {
			fmt.Println(line)
		}
		return 0
	}
	if flags.NArg() == 0 {
		flags.Usage()
		return 2
	}
	options.ReadOnly, options.ReadWrite, options.Env, options.Allow = readOnly, readWrite, env, allow
	options.Hide = hides
	for _, spec := range publishes {
		published, err := client.ParsePublish(spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8: %v\n", err)
			return 2
		}
		options.Publish = append(options.Publish, published)
	}
	options.Command = flags.Args()

	status, err := client.Run(options)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gr8: %v\n", err)
		return sandbox.ExitCannotRun
	}
	return status
}
