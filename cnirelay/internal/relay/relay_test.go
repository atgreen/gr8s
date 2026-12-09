// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// decodeRequest is the agent's side of the wire, for checking what the relay sent.
func decodeRequest(t *testing.T, b []byte) Request {
	t.Helper()
	var r Request
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		b = b[n:]
		field, wire := int(tag>>3), int(tag&7)
		if wire == wireVarint {
			v, n := binary.Uvarint(b)
			b = b[n:]
			if field == 1 {
				r.ProtocolVersion = uint32(v)
			}
			continue
		}
		l, n := binary.Uvarint(b)
		v := string(b[n : n+int(l)])
		b = b[n+int(l):]
		switch field {
		case 2:
			r.Command = v
		case 3:
			r.NetworkConfiguration = []byte(v)
		case 4:
			r.ContainerID = v
		case 5:
			r.NetworkNamespace = v
		case 6:
			r.InterfaceName = v
		case 7:
			r.Arguments = v
		case 8:
			r.PluginPath = v
		}
	}
	return r
}

func (r *Response) marshal() []byte {
	var b []byte
	b = appendVarint(b, 1, uint64(r.ProtocolVersion))
	if r.Success {
		b = appendVarint(b, 2, 1)
	}
	b = appendBytes(b, 3, r.ResultJSON)
	b = appendVarint(b, 4, uint64(r.ErrorCode))
	b = appendBytes(b, 5, []byte(r.ErrorMessage))
	b = appendBytes(b, 6, []byte(r.ErrorDetails))
	// A field this relay does not know must be skipped, not fatal.
	b = appendBytes(b, 15, []byte("future"))
	return b
}

// fakeAgent serves one connection on a fresh socket: it hands the decoded
// request to RECEIVED and answers with REPLY, or never answers when REPLY is nil.
func fakeAgent(t *testing.T, reply *Response, received chan<- Request) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "gr8s-cni.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		var header [4]byte
		io.ReadFull(connection, header[:])
		body := make([]byte, binary.BigEndian.Uint32(header[:]))
		io.ReadFull(connection, body)
		received <- decodeRequest(t, body)
		if reply == nil {
			time.Sleep(time.Second)
			return
		}
		payload := reply.marshal()
		connection.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...))
	}()
	return socket
}

func environment(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func invoke(t *testing.T, socket, command string) (int, string) {
	t.Helper()
	var output bytes.Buffer
	configuration := `{"cniVersion":"1.0.0","name":"gr8s","type":"gr8s","socket":"` + socket + `"}`
	code := Main(strings.NewReader(configuration), &output, environment(map[string]string{
		"CNI_COMMAND": command, "CNI_CONTAINERID": "c1", "CNI_NETNS": "/var/run/netns/p1",
		"CNI_IFNAME": "eth0", "CNI_ARGS": "K8S_POD_NAME=p1", "CNI_PATH": "/opt/cni/bin",
	}))
	return code, output.String()
}

func TestAddRelaysTheRequestAndPrintsTheResult(t *testing.T) {
	received := make(chan Request, 1)
	result := `{"cniVersion":"1.1.0","ips":[{"address":"10.42.0.7/24"}]}`
	socket := fakeAgent(t, &Response{ProtocolVersion: ProtocolVersion, Success: true, ResultJSON: []byte(result)}, received)
	code, output := invoke(t, socket, "ADD")
	if code != 0 || output != result+"\n" {
		t.Fatalf("got %d %q", code, output)
	}
	request := <-received
	if request.ProtocolVersion != ProtocolVersion || request.Command != "ADD" || request.ContainerID != "c1" ||
		request.NetworkNamespace != "/var/run/netns/p1" || request.InterfaceName != "eth0" ||
		request.Arguments != "K8S_POD_NAME=p1" || request.PluginPath != "/opt/cni/bin" ||
		!strings.Contains(string(request.NetworkConfiguration), socket) {
		t.Fatalf("agent received %+v", request)
	}
}

func TestAgentFailureBecomesACNIError(t *testing.T) {
	socket := fakeAgent(t, &Response{ProtocolVersion: ProtocolVersion, ErrorMessage: "no address", ErrorDetails: "pool full"},
		make(chan Request, 1))
	code, output := invoke(t, socket, "ADD")
	if code != 1 || output != `{"cniVersion":"1.1.0","code":100,"msg":"no address","details":"pool full"}`+"\n" {
		t.Fatalf("got %d %q", code, output)
	}
}

func TestAgentErrorCodeIsKept(t *testing.T) {
	socket := fakeAgent(t, &Response{ProtocolVersion: ProtocolVersion, ErrorCode: 11, ErrorMessage: "try again"},
		make(chan Request, 1))
	if code, output := invoke(t, socket, "DEL"); code != 1 || !strings.Contains(output, `"code":11`) {
		t.Fatalf("got %d %q", code, output)
	}
}

func TestUnsupportedProtocolVersionIsRefused(t *testing.T) {
	socket := fakeAgent(t, &Response{ProtocolVersion: 3, Success: true}, make(chan Request, 1))
	if code, output := invoke(t, socket, "ADD"); code != 1 || !strings.Contains(output, "protocol version 3") {
		t.Fatalf("got %d %q", code, output)
	}
}

func TestSilentAgentTimesOut(t *testing.T) {
	defer func(previous time.Duration) { Timeout = previous }(Timeout)
	Timeout = 100 * time.Millisecond
	socket := fakeAgent(t, nil, make(chan Request, 1))
	if code, output := invoke(t, socket, "ADD"); code != 1 || !strings.Contains(output, "timed out waiting") {
		t.Fatalf("got %d %q", code, output)
	}
}

func TestMissingAgentIsUnavailable(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "absent.sock")
	if code, output := invoke(t, socket, "ADD"); code != 1 || !strings.Contains(output, "unavailable") {
		t.Fatalf("got %d %q", code, output)
	}
}

func TestVersionIsAnsweredLocally(t *testing.T) {
	var output bytes.Buffer
	code := Main(strings.NewReader(""), &output, environment(map[string]string{"CNI_COMMAND": "VERSION"}))
	var result versionResult
	if code != 0 || json.Unmarshal(output.Bytes(), &result) != nil || result.CNIVersion != "1.1.0" ||
		strings.Join(result.SupportedVersions, ",") != "0.4.0,1.0.0,1.1.0" {
		t.Fatalf("got %d %q", code, output.String())
	}
}

func TestBadInvocationsAreCNIErrors(t *testing.T) {
	for name, c := range map[string]struct{ command, configuration, want string }{
		"no command":      {"", `{}`, "CNI_COMMAND is required"},
		"not JSON":        {"ADD", `{`, "invalid network configuration"},
		"no socket":       {"ADD", `{"type":"gr8s"}`, "socket is required"},
		"relative socket": {"ADD", `{"socket":"run/gr8s-cni.sock"}`, "absolute path"},
	} {
		var output bytes.Buffer
		code := Main(strings.NewReader(c.configuration), &output, environment(map[string]string{"CNI_COMMAND": c.command}))
		if code != 1 || !strings.Contains(output.String(), c.want) || !strings.Contains(output.String(), `"code":100`) {
			t.Errorf("%s: got %d %q", name, code, output.String())
		}
	}
}
