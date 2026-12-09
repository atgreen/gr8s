// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

// Package relay is the gr8s CNI plugin: CNI-MAIN in src/network/cni.lisp, without
// the Lisp image. It answers VERSION itself and relays every other command to the
// node agent's Unix socket as one length-prefixed CniRequest frame.
package relay

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"time"
)

// Timeout bounds the whole agent call, as CALL-AGENT-CNI's default does.
var Timeout = 5 * time.Second

// cniError is CNI-ERROR-RESULT; the fields are in its order.
type cniError struct {
	CNIVersion string `json:"cniVersion"`
	Code       uint32 `json:"code"`
	Msg        string `json:"msg"`
	Details    string `json:"details"`
}

type versionResult struct {
	CNIVersion        string   `json:"cniVersion"`
	SupportedVersions []string `json:"supportedVersions"`
}

// Main runs one CNI invocation and returns the process exit code.
func Main(input io.Reader, output io.Writer, getenv func(string) string) int {
	code, err := run(input, output, getenv)
	if err != nil {
		writeJSON(output, cniError{CNIVersion: "1.1.0", Code: 100, Msg: err.Error()})
		return 1
	}
	return code
}

func run(input io.Reader, output io.Writer, getenv func(string) string) (int, error) {
	command := getenv("CNI_COMMAND")
	if command == "" {
		return 0, errors.New("CNI_COMMAND is required")
	}
	configuration, err := io.ReadAll(input)
	if err != nil {
		return 0, err
	}
	if command == "VERSION" {
		writeJSON(output, versionResult{"1.1.0", []string{"0.4.0", "1.0.0", "1.1.0"}})
		return 0, nil
	}
	socket, err := agentSocketPath(configuration)
	if err != nil {
		return 0, err
	}
	response, err := Call(socket, &Request{
		ProtocolVersion:      ProtocolVersion,
		Command:              command,
		NetworkConfiguration: configuration,
		ContainerID:          getenv("CNI_CONTAINERID"),
		NetworkNamespace:     getenv("CNI_NETNS"),
		InterfaceName:        getenv("CNI_IFNAME"),
		Arguments:            getenv("CNI_ARGS"),
		PluginPath:           getenv("CNI_PATH"),
	})
	if err != nil {
		return 0, err
	}
	if response.ProtocolVersion != ProtocolVersion {
		return 0, fmt.Errorf("Unsupported gr8s node protocol version %d (supported: %d)",
			response.ProtocolVersion, ProtocolVersion)
	}
	if !response.Success {
		code := response.ErrorCode
		if code == 0 {
			code = 100
		}
		writeJSON(output, cniError{"1.1.0", code, response.ErrorMessage, response.ErrorDetails})
		return 1, nil
	}
	if len(response.ResultJSON) > 0 {
		output.Write(append(response.ResultJSON, '\n'))
	}
	return 0, nil
}

// agentSocketPath is CNI-AGENT-SOCKET-PATH: the configuration's absolute "socket".
func agentSocketPath(configuration []byte) (string, error) {
	var object map[string]any
	if err := json.Unmarshal(configuration, &object); err != nil {
		return "", fmt.Errorf("invalid network configuration: %v", err)
	}
	socket, _ := object["socket"].(string)
	if socket == "" {
		return "", errors.New("socket is required")
	}
	if !filepath.IsAbs(socket) {
		return "", errors.New("socket must be an absolute path")
	}
	return socket, nil
}

// Call sends REQUEST to the agent at SOCKET and returns its CniResponse.
func Call(socket string, request *Request) (*Response, error) {
	connection, err := net.DialTimeout("unix", socket, Timeout)
	if err != nil {
		return nil, fmt.Errorf("gr8s agent CNI service is unavailable: %v", err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(Timeout))
	payload := request.Marshal()
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(payload)), uint32(len(payload)))
	if _, err := connection.Write(append(frame, payload...)); err != nil {
		return nil, transportError(err)
	}
	var header [4]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("agent CNI peer closed without a response")
		}
		return nil, transportError(err)
	}
	length := binary.BigEndian.Uint32(header[:])
	if length > maxFrame {
		return nil, fmt.Errorf("agent CNI message exceeds %d bytes", maxFrame)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(connection, body); err != nil {
		return nil, transportError(err)
	}
	return UnmarshalResponse(body)
}

func transportError(err error) error {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return errors.New("timed out waiting for the gr8s agent CNI service")
	}
	return fmt.Errorf("gr8s agent CNI service is unavailable: %v", err)
}

func writeJSON(output io.Writer, value any) {
	b, _ := json.Marshal(value)
	output.Write(append(b, '\n'))
}
