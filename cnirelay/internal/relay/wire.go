// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ProtocolVersion is +node-protocol-version+ in src/protocol/node-protocol.lisp.
const ProtocolVersion = 2

// maxFrame is +agent-cni-maximum-frame-size+: 16 MiB.
const maxFrame = 16 << 20

// Request is gr8s.node.v1.CniRequest (proto/gr8s/node/v1/node.proto).
type Request struct {
	ProtocolVersion      uint32
	Command              string
	NetworkConfiguration []byte
	ContainerID          string
	NetworkNamespace     string
	InterfaceName        string
	Arguments            string
	PluginPath           string
}

// Response is gr8s.node.v1.CniResponse.
type Response struct {
	ProtocolVersion uint32
	Success         bool
	ResultJSON      []byte
	ErrorCode       uint32
	ErrorMessage    string
	ErrorDetails    string
}

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

func appendTag(b []byte, field, wire int) []byte {
	return binary.AppendUvarint(b, uint64(field<<3|wire))
}

// appendBytes writes a length-delimited field, omitting it when empty as proto3 does.
func appendBytes(b []byte, field int, value []byte) []byte {
	if len(value) == 0 {
		return b
	}
	b = appendTag(b, field, wireBytes)
	b = binary.AppendUvarint(b, uint64(len(value)))
	return append(b, value...)
}

func appendVarint(b []byte, field int, value uint64) []byte {
	if value == 0 {
		return b
	}
	b = appendTag(b, field, wireVarint)
	return binary.AppendUvarint(b, value)
}

// Marshal encodes the request in protobuf wire format.
func (r *Request) Marshal() []byte {
	var b []byte
	b = appendVarint(b, 1, uint64(r.ProtocolVersion))
	b = appendBytes(b, 2, []byte(r.Command))
	b = appendBytes(b, 3, r.NetworkConfiguration)
	b = appendBytes(b, 4, []byte(r.ContainerID))
	b = appendBytes(b, 5, []byte(r.NetworkNamespace))
	b = appendBytes(b, 6, []byte(r.InterfaceName))
	b = appendBytes(b, 7, []byte(r.Arguments))
	b = appendBytes(b, 8, []byte(r.PluginPath))
	return b
}

var errTruncated = errors.New("truncated CniResponse")

// UnmarshalResponse decodes a CniResponse, skipping fields it does not know.
func UnmarshalResponse(b []byte) (*Response, error) {
	r := &Response{}
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errTruncated
		}
		b = b[n:]
		field, wire := int(tag>>3), int(tag&7)
		switch wire {
		case wireVarint:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return nil, errTruncated
			}
			b = b[n:]
			switch field {
			case 1:
				r.ProtocolVersion = uint32(v)
			case 2:
				r.Success = v != 0
			case 4:
				r.ErrorCode = uint32(v)
			}
		case wireBytes:
			l, n := binary.Uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				return nil, errTruncated
			}
			v := b[n : n+int(l)]
			b = b[n+int(l):]
			switch field {
			case 3:
				r.ResultJSON = append([]byte(nil), v...)
			case 5:
				r.ErrorMessage = string(v)
			case 6:
				r.ErrorDetails = string(v)
			}
		case wireFixed64:
			if len(b) < 8 {
				return nil, errTruncated
			}
			b = b[8:]
		case wireFixed32:
			if len(b) < 4 {
				return nil, errTruncated
			}
			b = b[4:]
		default:
			return nil, fmt.Errorf("CniResponse field %d has unsupported wire type %d", field, wire)
		}
	}
	return r, nil
}
