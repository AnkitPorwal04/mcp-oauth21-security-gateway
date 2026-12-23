package guardrails

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadSSEResponse(t *testing.T) {
	t.Parallel()

	const response = `{"jsonrpc":"2.0","id":7,"result":{}}`
	tests := []struct {
		name    string
		stream  string
		want    string
		wantErr error
	}{
		{"single event", "event: message\ndata: " + response + "\n\n", response, nil},
		{"CRLF and no space", "data:" + response + "\r\n\r\n", response, nil},
		{"empty first event", "id: 1\nretry: 10\ndata:\n\ndata: " + response + "\n\n", response, nil},
		{"data on several lines", "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":7,\"result\":{}}\n\n", "{\"jsonrpc\":\"2.0\",\n\"id\":7,\"result\":{}}", nil},
		{"skips notification", `data: {"jsonrpc":"2.0","method":"notifications/progress"}` + "\n\ndata: " + response + "\n\n", response, nil},
		{"skips server request with the same id", `data: {"jsonrpc":"2.0","id":7,"method":"ping"}` + "\n\ndata: " + response + "\n\n", response, nil},
		{"skips another id", `data: {"jsonrpc":"2.0","id":8,"result":{}}` + "\n\ndata: " + response + "\n\n", response, nil},
		{"no response", ": keep-alive\n\n", "", ErrInvalidJSONRPC},
		{"cut off event", "data: " + response + "\n", "", ErrInvalidJSONRPC},
		{"too large", "data: " + strings.Repeat("x", 300) + "\n\n", "", ErrResponseTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadSSEResponse(strings.NewReader(tt.stream), json.RawMessage("7"), 256)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if string(got) != tt.want {
				t.Fatalf("response = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReadSSEResponseDoesNotWaitForTheStreamToEnd(t *testing.T) {
	t.Parallel()

	reader, writer := io.Pipe()
	t.Cleanup(func() { _ = writer.Close() })
	go func() { _, _ = io.WriteString(writer, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n") }()
	if _, err := ReadSSEResponse(reader, json.RawMessage("1"), 1024); err != nil {
		t.Fatalf("ReadSSEResponse() error = %v", err)
	}
}

func TestIsRPCError(t *testing.T) {
	t.Parallel()

	tests := map[string]bool{
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no"}}`:    true,
		`{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"no"}}`: true,
		`{"jsonrpc":"2.0","error":{"code":-32001,"message":"no"}}`:           true,
		`{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"no"}}`:    false,
		`{"jsonrpc":"2.0","id":1,"error":{"message":"no code"}}`:             false,
		`{"jsonrpc":"2.0","id":1,"result":{}}`:                               false,
		`{"error":"not_found"}`:                                              false,
		`<html>`:                                                             false,
	}
	for body, want := range tests {
		if got := IsRPCError([]byte(body), json.RawMessage("1")); got != want {
			t.Errorf("IsRPCError(%s) = %v, want %v", body, got, want)
		}
	}
}
