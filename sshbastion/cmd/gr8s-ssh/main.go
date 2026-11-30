// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

// gr8s-ssh is the egress proxy's SSH bastion for one connection (podster-wv1w.31):
// the proxy starts it with the connection on stdin and stdout, preceded by one JSON
// line of what to do (bastion.Config). It exits when the connection ends.
//
// As `gr8s-ssh agent` it is instead a SigningKey's agent for one connection to the
// node's agent socket (podster-0ii.4), after one JSON line of signer.Config, and
// reports each signature it makes as a JSON line on stderr.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/atgreen/gr8s/sshbastion/bastion"
	"github.com/atgreen/gr8s/sshbastion/signer"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "agent" {
		serveAgent()
		return
	}
	config, in, err := bastion.ReadConfig(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gr8s-ssh: %v\n", err)
		os.Exit(2)
	}
	conn := &stdioConn{in: in, out: os.Stdout}
	dial := func(address string) (net.Conn, error) { return net.DialTimeout("tcp", address, 30*time.Second) }
	if err := bastion.Serve(conn, config, dial); err != nil {
		fmt.Fprintf(os.Stderr, "gr8s-ssh %s: %v\n", config.Host, err)
		os.Exit(1)
	}
}

// serveAgent answers the agent protocol on stdin and stdout with a SigningKey.
func serveAgent() {
	config, in, err := signer.ReadConfig(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gr8s-ssh agent: %v\n", err)
		os.Exit(2)
	}
	reports := json.NewEncoder(os.Stderr)
	report := func(signature signer.Signature) { _ = reports.Encode(signature) }
	if err := signer.Serve(&stdioConn{in: in, out: os.Stdout}, config, report); err != nil {
		fmt.Fprintf(os.Stderr, "gr8s-ssh agent: %v\n", err)
		os.Exit(1)
	}
}

// stdioConn is the connection on stdin and stdout, as a net.Conn.
type stdioConn struct {
	in  io.Reader
	out io.WriteCloser
}

func (c *stdioConn) Read(p []byte) (int, error)       { return c.in.Read(p) }
func (c *stdioConn) Write(p []byte) (int, error)      { return c.out.Write(p) }
func (c *stdioConn) Close() error                     { return c.out.Close() }
func (c *stdioConn) LocalAddr() net.Addr              { return stdioAddr{} }
func (c *stdioConn) RemoteAddr() net.Addr             { return stdioAddr{} }
func (c *stdioConn) SetDeadline(time.Time) error      { return nil }
func (c *stdioConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stdioConn) SetWriteDeadline(time.Time) error { return nil }

type stdioAddr struct{}

func (stdioAddr) Network() string { return "stdio" }
func (stdioAddr) String() string  { return "stdio" }
