// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package bastion

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// upstream is a fake SSH server for a client with the real key, recording who logged
// in with what. A command runs `cat` (stdin to stdout, "err" to stderr, exit 3). A
// shell says its terminal ("pty TERM COLSxROWS", or "no pty"), then echoes its input
// and exits 0. Terminal sizes and signals are recorded as they come.
type upstream struct {
	address string
	hostKey ssh.PublicKey
	mu      sync.Mutex
	users   []string
	offered []string
	events  []string // pty, exec, shell, window-change and signal requests, in order
}

func (u *upstream) record(event string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.events = append(u.events, event)
}

func (u *upstream) recorded() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return strings.Join(u.events, ";")
}

func startUpstream(t *testing.T, realKey ssh.PublicKey) *upstream {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	server := &upstream{hostKey: signer.PublicKey()}
	config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		server.mu.Lock()
		defer server.mu.Unlock()
		server.offered = append(server.offered, ssh.FingerprintSHA256(key))
		if !bytes.Equal(key.Marshal(), realKey.Marshal()) {
			return nil, errors.New("not the key")
		}
		server.users = append(server.users, meta.User())
		return nil, nil
	}}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	server.address = listener.Addr().String()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_, channels, requests, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for newChannel := range channels {
					channel, channelRequests, _ := newChannel.Accept()
					go func() {
						terminal := "no pty"
						for request := range channelRequests {
							switch request.Type {
							case "pty-req":
								var pty struct {
									Term                         string
									Columns, Rows, Width, Height uint32
									Modes                        string
								}
								_ = ssh.Unmarshal(request.Payload, &pty)
								terminal = fmt.Sprintf("pty %s %dx%d", pty.Term, pty.Columns, pty.Rows)
								server.record(terminal)
								_ = request.Reply(true, nil)
							case "window-change":
								var size struct{ Columns, Rows, Width, Height uint32 }
								_ = ssh.Unmarshal(request.Payload, &size)
								server.record(fmt.Sprintf("window %dx%d", size.Columns, size.Rows))
							case "signal":
								var signal struct{ Signal string }
								_ = ssh.Unmarshal(request.Payload, &signal)
								server.record("signal " + signal.Signal)
							case "exec":
								var exec struct{ Command string }
								_ = ssh.Unmarshal(request.Payload, &exec)
								server.record("exec " + exec.Command)
								_ = request.Reply(true, nil)
								go func() {
									_, _ = io.Copy(channel, channel)
									fmt.Fprint(channel.Stderr(), "err")
									_, _ = channel.SendRequest("exit-status", false, []byte{0, 0, 0, 3})
									channel.Close()
								}()
							case "shell":
								server.record("shell")
								_ = request.Reply(true, nil)
								go func() {
									fmt.Fprintln(channel, terminal)
									_, _ = io.Copy(channel, channel)
									_, _ = channel.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
									channel.Close()
								}()
							default:
								_ = request.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()
	return server
}

type fixture struct {
	config     Config
	upstream   *upstream
	knownHosts string // the sandbox's: the host CA as an @cert-authority
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	_, realPrivate, _ := ed25519.GenerateKey(rand.Reader)
	realBlock, _ := ssh.MarshalPrivateKey(realPrivate, "")
	realSigner, _ := ssh.NewSignerFromKey(realPrivate)
	server := startUpstream(t, realSigner.PublicKey())
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caDER, _ := x509.MarshalECPrivateKey(ca)
	caPublic, _ := ssh.NewPublicKey(&ca.PublicKey)
	_, port, _ := net.SplitHostPort(server.address)
	return fixture{
		config: Config{
			Host: "git.example", Address: server.address, PrivateKey: string(pem.EncodeToMemory(realBlock)),
			KnownHosts: fmt.Sprintf("[git.example]:%s %s", port, ssh.MarshalAuthorizedKey(server.hostKey)),
			HostCA:     string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caDER})),
		},
		upstream:   server,
		knownHosts: "@cert-authority * " + string(ssh.MarshalAuthorizedKey(caPublic)),
	}
}

// connect is the sandbox: ssh to the bastion as git@git.example, checking its host key
// as OpenSSH would against the sandbox's known_hosts.
func (f fixture) connect(t *testing.T) *ssh.Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(f.knownHosts), 0o600); err != nil {
		t.Fatal(err)
	}
	callback, err := knownhosts.New(path)
	if err != nil {
		t.Fatal(err)
	}
	// A loopback pair, not net.Pipe: both ends of an SSH handshake write first.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	sandbox, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	bastionSide, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() {
		served <- Serve(bastionSide, f.config, func(address string) (net.Conn, error) {
			return net.Dial("tcp", address)
		})
	}()
	go func() { <-served }()
	conn, channels, requests, err := ssh.NewClientConn(sandbox, "git.example:22",
		&ssh.ClientConfig{User: "git", HostKeyCallback: callback,
			HostKeyAlgorithms: []string{ssh.CertAlgoED25519v01}})
	if err != nil {
		t.Fatalf("the sandbox's handshake: %v", err)
	}
	client := ssh.NewClient(conn, channels, requests)
	t.Cleanup(func() { client.Close() })
	return client
}

// run runs command (or a shell, for "") through the bastion, as the sandbox does
// without a terminal. It returns stdout, stderr and the exit status.
func (f fixture) run(t *testing.T, command, stdin string) (string, string, int) {
	t.Helper()
	session, err := f.connect(t).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	session.Stdin, session.Stdout, session.Stderr = strings.NewReader(stdin), &stdout, &stderr
	if command == "" {
		err = session.Shell()
		if err == nil {
			err = session.Wait()
		}
	} else {
		err = session.Run(command)
	}
	status := 0
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		status = exit.ExitStatus()
	} else if err != nil {
		t.Fatalf("running %q: %v", command, err)
	}
	return stdout.String(), stderr.String(), status
}

func TestTheBastionBridgesACommandWithTheRealKey(t *testing.T) {
	f := newFixture(t)
	stdout, stderr, status := f.run(t, "git-upload-pack 'me/repo.git'", "want abc\n")
	if stdout != "want abc\n" || stderr != "err" || status != 3 {
		t.Errorf("got %q %q %d", stdout, stderr, status)
	}
	if strings.Join(f.upstream.users, ",") != "git" {
		t.Errorf("upstream logins %v", f.upstream.users)
	}
	// A configured user wins over the sandbox's.
	f.config.User = "deploy"
	f.run(t, "true", "")
	if strings.Join(f.upstream.users, ",") != "git,deploy" {
		t.Errorf("upstream logins %v", f.upstream.users)
	}
}

func TestTheKeyIsNeverSentToAHostThatIsntTheKnownOne(t *testing.T) {
	f := newFixture(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(other)
	_, port, _ := net.SplitHostPort(f.config.Address)
	f.config.KnownHosts = fmt.Sprintf("[git.example]:%s %s", port, ssh.MarshalAuthorizedKey(otherSigner.PublicKey()))
	_, stderr, status := f.run(t, "true", "")
	if status != 255 || !strings.Contains(stderr, "not the one known") {
		t.Errorf("got %q %d", stderr, status)
	}
	f.config.KnownHosts = ""
	_, stderr, status = f.run(t, "true", "")
	if status != 255 || !strings.Contains(stderr, "no known key for git.example") {
		t.Errorf("got %q %d", stderr, status)
	}
	if len(f.upstream.offered) != 0 {
		t.Errorf("the key was offered to the wrong host: %v", f.upstream.offered)
	}
}

// A person in a session's terminal runs ssh HOST: a shell, with a terminal of the
// sandbox's size and type, logged in with the real key.
func TestAShellIsBridgedWithItsTerminal(t *testing.T) {
	f := newFixture(t)
	session, err := f.connect(t).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	session.Stdin, session.Stdout = strings.NewReader("ls\n"), &stdout
	if err := session.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400}); err != nil {
		t.Fatalf("the terminal: %v", err)
	}
	if err := session.Shell(); err != nil {
		t.Fatalf("the shell: %v", err)
	}
	if err := session.Wait(); err != nil {
		t.Fatalf("the shell's end: %v", err)
	}
	if stdout.String() != "pty xterm-256color 80x24\nls\n" {
		t.Errorf("got %q", stdout.String())
	}
	if got := f.upstream.recorded(); got != "pty xterm-256color 80x24;shell" {
		t.Errorf("upstream saw %q", got)
	}
	if strings.Join(f.upstream.users, ",") != "git" {
		t.Errorf("upstream logins %v", f.upstream.users)
	}
}

// ssh -T HOST: a shell with no terminal, its input and output piped.
func TestAShellWithoutATerminal(t *testing.T) {
	f := newFixture(t)
	stdout, _, status := f.run(t, "", "uname -a\n")
	if stdout != "no pty\nuname -a\n" || status != 0 {
		t.Errorf("got %q %d", stdout, status)
	}
}

// ssh -t HOST top: a command, given a terminal.
func TestACommandWithATerminal(t *testing.T) {
	f := newFixture(t)
	session, err := f.connect(t).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestPty("vt100", 50, 132, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	var exit *ssh.ExitError
	if err := session.Run("top"); !errors.As(err, &exit) || exit.ExitStatus() != 3 {
		t.Errorf("got %v", err)
	}
	if got := f.upstream.recorded(); got != "pty vt100 132x50;exec top" {
		t.Errorf("upstream saw %q", got)
	}
}

// A terminal resized, and Ctrl-C sent as a signal, reach the host while the shell runs.
func TestAResizeAndASignalReachTheHost(t *testing.T) {
	f := newFixture(t)
	session, err := f.connect(t).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, _ := session.StdinPipe()
	stdout, _ := session.StdoutPipe()
	if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	line := make([]byte, len("pty xterm 80x24\n"))
	if _, err := io.ReadFull(stdout, line); err != nil {
		t.Fatalf("the shell's first line: %v", err)
	}
	if err := session.WindowChange(50, 200); err != nil {
		t.Fatal(err)
	}
	if err := session.Signal(ssh.SIGINT); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	want := "pty xterm 80x24;shell;window 200x50;signal INT"
	for f.upstream.recorded() != want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := f.upstream.recorded(); got != want {
		t.Errorf("upstream saw %q, want %q", got, want)
	}
	stdin.Close()
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	if err := session.Wait(); err != nil {
		t.Errorf("the shell's end: %v", err)
	}
}

// Still no forwarding: a shell is a session, not a tunnel.
func TestPortForwardingIsStillRefused(t *testing.T) {
	f := newFixture(t)
	if conn, err := f.connect(t).Dial("tcp", "127.0.0.1:22"); err == nil {
		conn.Close()
		t.Error("a direct-tcpip channel was opened")
	}
}

func TestHostKeyAlgorithmsReadPlainAndHashedEntries(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	line := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	hashed := knownhosts.HashHostname("github.com")
	for _, knownHosts := range []string{"github.com " + line, "other.example,github.com " + line, hashed + " " + line} {
		if got := HostKeyAlgorithms([]byte(knownHosts), "github.com", "22"); strings.Join(got, ",") != ssh.KeyAlgoED25519 {
			t.Errorf("%q: %v", knownHosts, got)
		}
	}
	if got := HostKeyAlgorithms([]byte("github.com "+line), "github.com", "2222"); got != nil {
		t.Errorf("another port matched: %v", got)
	}
	if got := HostKeyAlgorithms([]byte("@cert-authority github.com "+line), "github.com", "22"); got != nil {
		t.Errorf("a CA line matched: %v", got)
	}
}

// OpenSSH's own client, as a person in a session's terminal runs it: ssh -tt HOST,
// trusting the bastion's host certificate through the CA, given a shell with a
// terminal of its TERM. Skipped without ssh.
func TestOpenSSHGetsAShellWithATerminal(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh")
	}
	f := newFixture(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = Serve(conn, f.config, func(address string) (net.Conn, error) { return net.Dial("tcp", address) })
			}()
		}
	}()
	directory := t.TempDir()
	knownHosts := filepath.Join(directory, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte(f.knownHosts), 0o600); err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	command := exec.Command(sshPath, "-tt", "-F", "/dev/null", "-p", port,
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+knownHosts, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlias=git.example", "git@127.0.0.1")
	command.Env = append(os.Environ(), "TERM=xterm-bastion-test")
	command.Stdin = strings.NewReader("echo hi\n")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "pty xterm-bastion-test") || !strings.Contains(string(output), "echo hi") {
		t.Errorf("ssh printed %q", output)
	}
	if got := f.upstream.recorded(); !strings.HasPrefix(got, "pty xterm-bastion-test ") || !strings.HasSuffix(got, ";shell") {
		t.Errorf("upstream saw %q", got)
	}
}
