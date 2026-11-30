// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// newKey is a fresh ed25519 key: its OpenSSH private key and its public key.
func newKey(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(private)
	return string(pem.EncodeToMemory(block)), signer.PublicKey()
}

// serve starts the agent for config on a Unix socket, returning its path and the
// signatures it reports.
func serve(t *testing.T, config Config) (string, func() []Signature) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	var mu sync.Mutex
	var reported []Signature
	report := func(signature Signature) {
		mu.Lock()
		defer mu.Unlock()
		reported = append(reported, signature)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = Serve(conn, config, report)
			}()
		}
	}()
	return path, func() []Signature {
		mu.Lock()
		defer mu.Unlock()
		return append([]Signature(nil), reported...)
	}
}

func dial(t *testing.T, path string) agent.ExtendedAgent {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return agent.NewClient(conn)
}

// blob is an SSHSIG blob, as ssh-keygen -Y sign asks an agent to sign.
func blob(namespace string, message []byte) []byte {
	hash := sha512.Sum512(message)
	return append([]byte("SSHSIG"), ssh.Marshal(sshsig{Namespace: namespace, HashAlg: "sha512", Hash: hash[:]})...)
}

func TestListsOnlyTheSigningKey(t *testing.T) {
	private, public := newKey(t)
	path, _ := serve(t, Config{PrivateKey: private})
	keys, err := dial(t, path).List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), public.Marshal()) {
		t.Fatalf("listed %v, want only the signing key", keys)
	}
}

func TestSignsAnSSHSIGInItsNamespaceAndReportsIt(t *testing.T) {
	private, public := newKey(t)
	path, reported := serve(t, Config{PrivateKey: private})
	data := blob("git", []byte("tree 0\n"))
	signature, err := dial(t, path).Sign(public, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := public.Verify(data, signature); err != nil {
		t.Fatalf("the signature doesn't verify: %v", err)
	}
	hash := sha512.Sum512([]byte("tree 0\n"))
	want := Signature{Namespace: "git", Key: ssh.FingerprintSHA256(public), HashAlg: "sha512",
		MessageHash: hex.EncodeToString(hash[:])}
	if got := reported(); len(got) != 1 || got[0] != want {
		t.Fatalf("reported %+v, want %+v", got, want)
	}
}

func TestRefusesWhatIsNotAnSSHSIGInItsNamespaces(t *testing.T) {
	private, public := newKey(t)
	path, reported := serve(t, Config{PrivateKey: private, Namespaces: []string{"git"}})
	client := dial(t, path)
	for name, data := range map[string][]byte{
		// What an SSH login has an agent sign: the key must log in nowhere.
		"a login":           ssh.Marshal(struct{ SessionID []byte }{[]byte("session")}),
		"another namespace": blob("file", []byte("x")),
		"trailing bytes":    append(blob("git", []byte("x")), 0),
		"an unknown hash": append([]byte("SSHSIG"),
			ssh.Marshal(sshsig{Namespace: "git", HashAlg: "md5", Hash: []byte("x")})...),
	} {
		if _, err := client.Sign(public, data); err == nil {
			t.Errorf("%s was signed", name)
		}
	}
	if got := reported(); len(got) != 0 {
		t.Fatalf("reported %+v for refusals", got)
	}
}

func TestTakesNoKeysAndKeepsItsOwn(t *testing.T) {
	private, public := newKey(t)
	path, _ := serve(t, Config{PrivateKey: private})
	client := dial(t, path)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := client.Add(agent.AddedKey{PrivateKey: other}); err == nil {
		t.Error("a key was added")
	}
	if err := client.RemoveAll(); err == nil {
		t.Error("the keys were removed")
	}
	if err := client.Lock([]byte("x")); err == nil {
		t.Error("the agent was locked")
	}
	if _, err := client.Sign(public, blob("git", []byte("x"))); err != nil {
		t.Fatalf("the key stopped signing: %v", err)
	}
}

func TestRefusesAPreambleWithoutAKey(t *testing.T) {
	if _, _, err := ReadConfig(strings.NewReader("{}\n")); err == nil {
		t.Fatal("a preamble without privateKey was read")
	}
	config, rest, err := ReadConfig(strings.NewReader("{\"privateKey\":\"k\",\"namespaces\":[\"git\"]}\nafter"))
	if err != nil || config.PrivateKey != "k" || len(config.Namespaces) != 1 {
		t.Fatalf("read %+v, %v", config, err)
	}
	if line, _ := rest.ReadString(0); line != "after" {
		t.Fatalf("the sandbox's bytes were %q", line)
	}
}

// What git runs: ssh-keygen -Y sign with only the public key, finding the private
// half in the agent, and a signature ssh-keygen -Y verify accepts.
func TestSshKeygenSignsGitCommitsThroughIt(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	private, public := newKey(t)
	path, reported := serve(t, Config{PrivateKey: private})
	dir := t.TempDir()
	publicFile := filepath.Join(dir, "key.pub")
	if err := os.WriteFile(publicFile, ssh.MarshalAuthorizedKey(public), 0o600); err != nil {
		t.Fatal(err)
	}
	message := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\na commit\n")
	sign := exec.Command(keygen, "-Y", "sign", "-n", "git", "-f", publicFile)
	sign.Env = append(os.Environ(), "SSH_AUTH_SOCK="+path)
	sign.Stdin = bytes.NewReader(message)
	signature, err := sign.Output()
	if err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v", err)
	}
	allowed := filepath.Join(dir, "allowed")
	line := "me@example.com " + string(ssh.MarshalAuthorizedKey(public))
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	signatureFile := filepath.Join(dir, "sig")
	if err := os.WriteFile(signatureFile, signature, 0o600); err != nil {
		t.Fatal(err)
	}
	verify := exec.Command(keygen, "-Y", "verify", "-f", allowed, "-I", "me@example.com", "-n", "git", "-s", signatureFile)
	verify.Stdin = bytes.NewReader(message)
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify: %v: %s", err, out)
	}
	if got := reported(); len(got) != 1 || got[0].Namespace != "git" {
		t.Fatalf("reported %+v", got)
	}
	refused := exec.Command(keygen, "-Y", "sign", "-n", "file", "-f", publicFile)
	refused.Env = sign.Env
	refused.Stdin = bytes.NewReader(message)
	if err := refused.Run(); err == nil {
		t.Fatal("ssh-keygen signed in the file namespace")
	}
}
