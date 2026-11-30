// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

// gr8s-ssh is the egress proxy's SSH bastion for one connection (podster-wv1w.31):
// the proxy starts it with the connection on stdin and stdout, preceded by one JSON
// line of what to do (bastion.Config). It exits when the connection ends.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/atgreen/gr8s/sshbastion/bastion"
)

func main() {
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
