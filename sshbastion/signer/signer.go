// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

// Package signer is a SigningKey credential's agent (podster-0ii.4). A gr8 sandbox
// signs its git commits with ssh-keygen -Y sign, which asks the agent at SSH_AUTH_SOCK;
// the node answers that socket and hands each connection here with what the run's
// SecurityProfile says: the real key and the signature namespaces it may make. The
// sandbox never holds the key.
//
// The agent signs SSHSIG blobs (PROTOCOL.sshsig) in those namespaces and nothing else:
// not an SSH login's session, so the key logs in nowhere, and not another namespace,
// so a key for git commits signs no files. It holds no other keys and takes none.
// Each signature is reported, so the run's flows say what was signed.
package signer

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Config is what the node sends, as one JSON line, before the sandbox's bytes.
type Config struct {
	// PrivateKey is the real key, in OpenSSH or PEM form, unencrypted.
	PrivateKey string `json:"privateKey"`
	// Namespaces are the SSHSIG namespaces the key may sign in; "git" when empty.
	Namespaces []string `json:"namespaces,omitempty"`
}

// Signature is what the agent reports of one signature it made: never the key, and
// of the message only its hash, which is all the agent sees of it.
type Signature struct {
	Namespace   string `json:"namespace"`
	Key         string `json:"key"`
	HashAlg     string `json:"hashAlgorithm"`
	MessageHash string `json:"messageHash"`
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
	if config.PrivateKey == "" {
		return Config{}, nil, errors.New("the preamble needs privateKey")
	}
	return config, reader, nil
}

// New returns the agent for config, which calls report for each signature it makes.
func New(config Config, report func(Signature)) (agent.ExtendedAgent, error) {
	key, err := ssh.ParseRawPrivateKey([]byte(config.PrivateKey))
	if err != nil {
		return nil, fmt.Errorf("the signing key: %w", err)
	}
	keyring := agent.NewKeyring().(agent.ExtendedAgent)
	if err := keyring.Add(agent.AddedKey{PrivateKey: key, Comment: "gr8s signing key"}); err != nil {
		return nil, fmt.Errorf("the signing key: %w", err)
	}
	namespaces := config.Namespaces
	if len(namespaces) == 0 {
		namespaces = []string{"git"}
	}
	return &signingAgent{keyring: keyring, namespaces: namespaces, report: report}, nil
}

// Serve answers the agent protocol on conn until it ends.
func Serve(conn io.ReadWriter, config Config, report func(Signature)) error {
	signing, err := New(config, report)
	if err != nil {
		return err
	}
	if err := agent.ServeAgent(signing, conn); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// sshsigMagic begins every blob ssh-keygen -Y sign has an agent sign.
var sshsigMagic = []byte("SSHSIG")

// sshsig is an SSHSIG blob after its magic (PROTOCOL.sshsig).
type sshsig struct {
	Namespace string
	Reserved  string
	HashAlg   string
	Hash      []byte
}

// parseSSHSIG is data as an SSHSIG blob, or an error when it is anything else.
func parseSSHSIG(data []byte) (sshsig, error) {
	var blob sshsig
	if !bytes.HasPrefix(data, sshsigMagic) {
		return blob, errors.New("only SSHSIG signatures are made: this key logs in nowhere")
	}
	if err := ssh.Unmarshal(data[len(sshsigMagic):], &blob); err != nil {
		return blob, fmt.Errorf("a malformed SSHSIG blob: %w", err)
	}
	if blob.HashAlg != "sha256" && blob.HashAlg != "sha512" {
		return blob, fmt.Errorf("an SSHSIG hash algorithm of %q", blob.HashAlg)
	}
	return blob, nil
}

var errRefused = errors.New("refused: this agent only signs")

// signingAgent is a keyring of one key that signs only SSHSIG blobs in namespaces.
type signingAgent struct {
	keyring    agent.ExtendedAgent
	namespaces []string
	report     func(Signature)
	mu         sync.Mutex
}

func (a *signingAgent) List() ([]*agent.Key, error) { return a.keyring.List() }

func (a *signingAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *signingAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	blob, err := parseSSHSIG(data)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(a.namespaces, blob.Namespace) {
		return nil, fmt.Errorf("refused: this key signs in %v, not %q", a.namespaces, blob.Namespace)
	}
	signature, err := a.keyring.SignWithFlags(key, data, flags)
	if err != nil {
		return nil, err
	}
	if a.report != nil {
		a.mu.Lock()
		a.report(Signature{Namespace: blob.Namespace, Key: ssh.FingerprintSHA256(key),
			HashAlg: blob.HashAlg, MessageHash: hex.EncodeToString(blob.Hash)})
		a.mu.Unlock()
	}
	return signature, nil
}

// The sandbox may not change what the agent holds, nor lock it.
func (a *signingAgent) Add(agent.AddedKey) error       { return errRefused }
func (a *signingAgent) Remove(ssh.PublicKey) error     { return errRefused }
func (a *signingAgent) RemoveAll() error               { return errRefused }
func (a *signingAgent) Lock([]byte) error              { return errRefused }
func (a *signingAgent) Unlock([]byte) error            { return errRefused }
func (a *signingAgent) Signers() ([]ssh.Signer, error) { return nil, errRefused }

func (a *signingAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
