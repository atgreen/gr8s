// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

// Package bastion is the egress proxy's SSH bastion (podster-wv1w.31). A gr8 sandbox
// that runs `ssh HOST COMMAND`, as git does, is captured to the node's egress proxy,
// which hands the connection here with what the run's SecurityProfile says: the real
// key, the host's known keys and the node's host CA. The bastion answers as HOST with
// a host certificate the sandbox trusts, connects to HOST with the real key, checks
// HOST's key against the known ones, and bridges the session: a command, as git runs
// it, or a shell, each with a terminal when the sandbox asks for one, its size changes
// and signals passed on. The sandbox never holds the key. Nothing is forwarded: no
// ports, agent or X11.
//
// The Pod is already known by its address, as for an HTTP credential, so the sandbox's
// own authentication is not asked for.
package bastion

import (
	"bufio"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Config is what the proxy sends, as one JSON line, before the sandbox's bytes.
type Config struct {
	// Host is the name the sandbox dialled: the host certificate's principal, and
	// the name its known keys are looked up by.
	Host string `json:"host"`
	// Address is HOST's address and port, as the proxy admitted it.
	Address string `json:"address"`
	// User is who to log in upstream as; the sandbox's user when empty.
	User string `json:"user,omitempty"`
	// PrivateKey is the real key, in OpenSSH or PEM form.
	PrivateKey string `json:"privateKey"`
	// KnownHosts holds HOST's keys in known_hosts form; without one for HOST the
	// bastion refuses rather than trust whatever answers.
	KnownHosts string `json:"knownHosts"`
	// HostCA is the private key (PEM) that signs the bastion's host certificate:
	// the node egress CA's, which the sandbox trusts as an @cert-authority.
	HostCA string `json:"hostCA"`
}

// ReadConfig reads the preamble line from in, and returns the reader the sandbox's
// bytes follow in.
func ReadConfig(in io.Reader) (Config, *bufio.Reader, error) {
	reader := bufio.NewReader(in)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return Config{}, nil, fmt.Errorf("reading the preamble: %w", err)
	}
	var config Config
	if err := json.Unmarshal(line, &config); err != nil {
		return Config{}, nil, fmt.Errorf("the preamble: %w", err)
	}
	if config.Host == "" || config.Address == "" || config.PrivateKey == "" || config.HostCA == "" {
		return Config{}, nil, errors.New("the preamble needs host, address, privateKey and hostCA")
	}
	return config, reader, nil
}

// Serve speaks SSH to the sandbox on conn as config.Host, and bridges each session's
// command to config.Host over a connection dial makes. It returns when conn ends.
func Serve(conn net.Conn, config Config, dial func(address string) (net.Conn, error)) error {
	hostKey, err := hostCertificate(config.Host, config.HostCA)
	if err != nil {
		return err
	}
	server := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-gr8s-bastion"}
	server.AddHostKey(hostKey)
	sandbox, channels, requests, err := ssh.NewServerConn(conn, server)
	if err != nil {
		return fmt.Errorf("the sandbox's handshake: %w", err)
	}
	defer sandbox.Close()
	go ssh.DiscardRequests(requests)
	var sessions sync.WaitGroup
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.Prohibited, "the gr8s bastion bridges sessions only, not forwarding")
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			session(channel, channelRequests, config, sandbox.User(), dial)
		}()
	}
	sessions.Wait()
	return nil
}

// hostCertificate is a fresh host key certified for host by the CA in caPEM, valid
// from five minutes ago for a day.
func hostCertificate(host, caPEM string) (ssh.Signer, error) {
	ca, err := ssh.ParsePrivateKey([]byte(caPEM))
	if err != nil {
		return nil, fmt.Errorf("the host CA: %w", err)
	}
	key, err := newHostKey()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	certificate := &ssh.Certificate{
		Key:             key.PublicKey(),
		CertType:        ssh.HostCert,
		KeyId:           "gr8s bastion for " + host,
		ValidPrincipals: []string{host},
		ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(24 * time.Hour).Unix()),
	}
	if err := certificate.SignCert(randReader, ca); err != nil {
		return nil, fmt.Errorf("certifying the host key: %w", err)
	}
	return ssh.NewCertSigner(certificate, key)
}

var randReader = rand.Reader

// newHostKey is a fresh Ed25519 key, used for one connection and then forgotten.
func newHostKey() (ssh.Signer, error) {
	_, private, err := ed25519.GenerateKey(randReader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(private)
}

// terminal is what a pty-req asks for (RFC 4254 6.2), to ask the host for the same.
type terminal struct {
	Term                         string
	Columns, Rows, Width, Height uint32
	Modes                        string
}

// terminalModes decodes RFC 4254 8's encoded modes: opcode and uint32 pairs up to
// TTY_OP_END. What can't be read ends them; the host's defaults stand for the rest.
func terminalModes(encoded string) ssh.TerminalModes {
	modes := ssh.TerminalModes{}
	for rest := []byte(encoded); len(rest) >= 5 && rest[0] != 0 && rest[0] < 160; rest = rest[5:] {
		modes[rest[0]] = binary.BigEndian.Uint32(rest[1:5])
	}
	return modes
}

// session serves one session channel: a terminal when asked for, then its exec or
// shell, bridged upstream; env is ignored, and anything else refused.
func session(channel ssh.Channel, requests <-chan *ssh.Request, config Config, user string,
	dial func(string) (net.Conn, error)) {
	defer channel.Close()
	var pty *terminal
	for request := range requests {
		switch request.Type {
		case "pty-req":
			var asked terminal
			if err := ssh.Unmarshal(request.Payload, &asked); err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			pty = &asked
			_ = request.Reply(true, nil)
		case "exec":
			var payload struct{ Command string }
			if err := ssh.Unmarshal(request.Payload, &payload); err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			_ = request.Reply(true, nil)
			exitStatus(channel, bridge(channel, requests, &payload.Command, pty, config, user, dial))
			return
		case "shell":
			if request.WantReply {
				_ = request.Reply(true, nil)
			}
			exitStatus(channel, bridge(channel, requests, nil, pty, config, user, dial))
			return
		case "env":
			if request.WantReply {
				_ = request.Reply(true, nil)
			}
		default:
			if request.WantReply {
				_ = request.Reply(false, nil)
			}
		}
	}
}

// passOn gives the host what the sandbox asks while its command or shell runs: a
// terminal's new size, and signals, as Ctrl-C in a terminal isn't. Nothing else is.
func passOn(requests <-chan *ssh.Request, remote *ssh.Session) {
	for request := range requests {
		ok := false
		switch request.Type {
		case "window-change":
			var size struct{ Columns, Rows, Width, Height uint32 }
			if ssh.Unmarshal(request.Payload, &size) == nil {
				ok = remote.WindowChange(int(size.Rows), int(size.Columns)) == nil
			}
		case "signal":
			var signal struct{ Signal string }
			if ssh.Unmarshal(request.Payload, &signal) == nil {
				ok = remote.Signal(ssh.Signal(signal.Signal)) == nil
			}
		}
		if request.WantReply {
			_ = request.Reply(ok, nil)
		}
	}
}

// bridge runs command on config.Host with the real key, or a shell when it is nil,
// in a terminal like pty when there is one. It copies the channel's input there and
// the output back, passes on the requests that follow, and returns the exit status.
func bridge(channel ssh.Channel, requests <-chan *ssh.Request, command *string, pty *terminal,
	config Config, user string, dial func(string) (net.Conn, error)) int {
	fail := func(format string, arguments ...any) int {
		fmt.Fprintf(channel.Stderr(), "gr8s: "+format+"\r\n", arguments...)
		return 255
	}
	signer, err := ssh.ParsePrivateKey([]byte(config.PrivateKey))
	if err != nil {
		return fail("the key for %s can't be read", config.Host)
	}
	_, port, err := net.SplitHostPort(config.Address)
	if err != nil {
		return fail("no port in %s", config.Address)
	}
	algorithms := HostKeyAlgorithms([]byte(config.KnownHosts), config.Host, port)
	if len(algorithms) == 0 {
		return fail("no known key for %s; add it to ~/.ssh/known_hosts (ssh-keyscan %s) and run again",
			config.Host, config.Host)
	}
	callback, err := knownHostsCallback(config.KnownHosts)
	if err != nil {
		return fail("the known keys: %v", err)
	}
	if config.User != "" {
		user = config.User
	}
	raw, err := dial(config.Address)
	if err != nil {
		return fail("reaching %s: %v", config.Host, err)
	}
	upstream, upstreamChannels, upstreamRequests, err := ssh.NewClientConn(raw,
		net.JoinHostPort(config.Host, port), &ssh.ClientConfig{
			User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: callback, HostKeyAlgorithms: algorithms, Timeout: 30 * time.Second,
		})
	if err != nil {
		raw.Close()
		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) {
			return fail("%s's key is not the one known for it; the key was not sent", config.Host)
		}
		return fail("%s: %v", config.Host, err)
	}
	client := ssh.NewClient(upstream, upstreamChannels, upstreamRequests)
	defer client.Close()
	remote, err := client.NewSession()
	if err != nil {
		return fail("a session on %s: %v", config.Host, err)
	}
	defer remote.Close()
	stdin, _ := remote.StdinPipe()
	stdout, _ := remote.StdoutPipe()
	stderr, _ := remote.StderrPipe()
	if pty != nil {
		if err := remote.RequestPty(pty.Term, int(pty.Rows), int(pty.Columns), terminalModes(pty.Modes)); err != nil {
			return fail("a terminal on %s: %v", config.Host, err)
		}
	}
	if command == nil {
		if err := remote.Shell(); err != nil {
			return fail("a shell on %s: %v", config.Host, err)
		}
	} else if err := remote.Start(*command); err != nil {
		return fail("running the command on %s: %v", config.Host, err)
	}
	go passOn(requests, remote)
	go func() {
		_, _ = io.Copy(stdin, channel)
		_ = stdin.Close()
	}()
	// The output, both streams, before the exit status: the sandbox's input may
	// never end, so it isn't waited for.
	var output sync.WaitGroup
	output.Add(2)
	go func() { defer output.Done(); _, _ = io.Copy(channel, stdout) }()
	go func() { defer output.Done(); _, _ = io.Copy(channel.Stderr(), stderr) }()
	status := 0
	if err := remote.Wait(); err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			status = exit.ExitStatus()
		} else {
			status = 255
		}
	}
	output.Wait()
	return status
}

func exitStatus(channel ssh.Channel, status int) {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, uint32(status))
	_, _ = channel.SendRequest("exit-status", false, payload)
	_ = channel.CloseWrite()
}

// knownHostsCallback checks a host's key against knownHosts, in known_hosts form.
func knownHostsCallback(knownHosts string) (ssh.HostKeyCallback, error) {
	file, err := os.CreateTemp("", "gr8s-ssh-known-hosts")
	if err != nil {
		return nil, err
	}
	defer os.Remove(file.Name())
	if _, err := file.WriteString(knownHosts); err != nil {
		file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	return knownhosts.New(file.Name())
}

// HostKeyAlgorithms are the host key algorithms of the keys knownHosts holds for host
// on port, plain or hashed, so the handshake asks for a key that can be checked.
func HostKeyAlgorithms(knownHosts []byte, host, port string) []string {
	name := host
	if port != "22" {
		name = "[" + host + "]:" + port
	}
	var algorithms []string
	for rest := knownHosts; len(rest) > 0; {
		marker, hosts, key, _, next, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			break
		}
		rest = next
		if marker != "" || !namesHost(hosts, name) {
			continue
		}
		for _, algorithm := range keyAlgorithms(key.Type()) {
			if !contains(algorithms, algorithm) {
				algorithms = append(algorithms, algorithm)
			}
		}
	}
	return algorithms
}

func namesHost(hosts []string, name string) bool {
	for _, entry := range hosts {
		if entry == name {
			return true
		}
		// |1|salt|hash: HMAC-SHA1 of the name, keyed by the salt.
		if fields := strings.Split(entry, "|"); len(fields) == 4 && fields[1] == "1" {
			salt, err1 := base64.StdEncoding.DecodeString(fields[2])
			hash, err2 := base64.StdEncoding.DecodeString(fields[3])
			if err1 == nil && err2 == nil {
				mac := hmac.New(sha1.New, salt)
				mac.Write([]byte(name))
				if hmac.Equal(mac.Sum(nil), hash) {
					return true
				}
			}
		}
	}
	return false
}

func keyAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{keyType}
}

func contains(list []string, item string) bool {
	for _, each := range list {
		if each == item {
			return true
		}
	}
	return false
}
