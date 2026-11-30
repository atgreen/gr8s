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
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// upstream is a fake SSH server that runs `cat` (stdin to stdout, "err" to stderr,
// exit 3) for a client with the real key, recording who logged in with what.
type upstream struct {
	address string
	hostKey ssh.PublicKey
	mu      sync.Mutex
	users   []string
	offered []string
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
						for request := range channelRequests {
							if request.Type != "exec" {
								_ = request.Reply(false, nil)
								continue
							}
							_ = request.Reply(true, nil)
							_, _ = io.Copy(channel, channel)
							fmt.Fprint(channel.Stderr(), "err")
							_, _ = channel.SendRequest("exit-status", false, []byte{0, 0, 0, 3})
							channel.Close()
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

// run is the sandbox: ssh to the bastion as git@git.example, checking its host key as
// OpenSSH would against the sandbox's known_hosts, and running command (or a shell,
// for ""). It returns stdout, stderr and the exit status.
func (f fixture) run(t *testing.T, command, stdin string) (string, string, int) {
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
	defer listener.Close()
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
	conn, channels, requests, err := ssh.NewClientConn(sandbox, "git.example:22",
		&ssh.ClientConfig{User: "git", HostKeyCallback: callback,
			HostKeyAlgorithms: []string{ssh.CertAlgoED25519v01}})
	if err != nil {
		t.Fatalf("the sandbox's handshake: %v", err)
	}
	client := ssh.NewClient(conn, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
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

func TestAShellIsRefusedSayingWhy(t *testing.T) {
	f := newFixture(t)
	_, stderr, status := f.run(t, "", "")
	if status != 1 || !strings.Contains(stderr, "not an interactive shell") {
		t.Errorf("got %q %d", stderr, status)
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
