package guardrails

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"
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
		{"CR only", "data: " + response + "\r\r", response, nil},
		{"leading BOM", "\ufeffdata: " + response + "\n\n", response, nil},
		{"mixed line endings", ": keep-alive\r\ndata: {\"id\":7,\rdata: \"result\":{}}\n\r", "{\"id\":7,\n\"result\":{}}", nil},
		{"BOM after first line is not stripped", ": ping\r\ufeffdata: " + response + "\r\r", "", ErrInvalidJSONRPC},
		{"only one BOM stripped", "\ufeff\ufeffdata: " + response + "\r\r", "", ErrInvalidJSONRPC},
		{"partial CR event", "data: " + response + "\r", "", ErrInvalidJSONRPC},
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

func TestReadSSEResponseByteLimit(t *testing.T) {
	t.Parallel()

	const response = `{"jsonrpc":"2.0","id":7,"result":{}}`
	const stream = "\ufeff: ping\r\ndata: " + response + "\r\r"
	// The ignored BOM, comment and skipped LF all count toward the limit.
	for _, limit := range []int64{int64(len(stream)), int64(len(stream) - 1)} {
		got, err := ReadSSEResponse(iotest.OneByteReader(strings.NewReader(stream)), json.RawMessage("7"), limit)
		if limit == int64(len(stream)) {
			if err != nil || string(got) != response {
				t.Fatalf("exact limit: got %q, %v", got, err)
			}
		} else if !errors.Is(err, ErrResponseTooLarge) || got != nil {
			t.Fatalf("over limit: got %q, %v, want ErrResponseTooLarge", got, err)
		}
	}
}

func TestReadSSEResponseDoesNotWaitForTheStreamToEnd(t *testing.T) {
	t.Parallel()

	for _, ending := range []string{"\n", "\r", "\r\n"} {
		t.Run(fmt.Sprintf("%q", ending), func(t *testing.T) {
			t.Parallel()
			reader, writer := io.Pipe()
			t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
			const response = `{"jsonrpc":"2.0","id":1,"result":{}}`
			// The last CR already ends the event; do not send the LF of a
			// possible CRLF pair until the reader has returned.
			stream := "data: " + response + ending + strings.TrimSuffix(ending, "\n")
			if ending == "\n" {
				stream += "\n"
			}
			go func() { _, _ = io.WriteString(writer, stream) }()
			type outcome struct {
				body []byte
				err  error
			}
			done := make(chan outcome, 1)
			go func() {
				body, err := ReadSSEResponse(reader, json.RawMessage("1"), 1024)
				done <- outcome{body, err}
			}()
			select {
			case got := <-done:
				if got.err != nil || string(got.body) != response {
					t.Fatalf("ReadSSEResponse() = %q, %v", got.body, got.err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("ReadSSEResponse() waited for bytes after the complete event")
			}
		})
	}
}

// messagesOf reads a whole event stream, step by step as the HTML standard describes it.
func messagesOf(stream string) []string {
	var messages []string
	stream = strings.TrimPrefix(stream, "\ufeff")
	lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(stream, "\r\n", "\n"), "\r", "\n"), "\n")
	var data []string
	for _, line := range lines[:len(lines)-1] { // the last one is not complete
		if line == "" {
			if len(data) > 0 {
				messages = append(messages, strings.Join(data, "\n"))
			}
			data = nil
			continue
		}
		field, value, _ := strings.Cut(line, ":") // a comment has the field ""
		if field == "data" {
			data = append(data, strings.TrimPrefix(value, " "))
		}
	}
	return messages
}

func FuzzReadSSEResponse(f *testing.F) {
	const response = `{"jsonrpc":"2.0","id":7,"result":{}}`
	f.Add("event: message\ndata: " + response + "\n\n")
	f.Add(": ping\r\n\r\nid: 1\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\ndata: " + response + "\r\n\r\n")
	f.Add("data:{\"id\":7,\ndata\ndata: \"result\":{}}\n\ndata: x\n\n")
	f.Add("data: " + strings.Repeat(" ", 300) + response + "\n\n")
	f.Add("\ufeffdata: " + response + "\r\r")
	f.Add(": ping\r\ndata: " + response + "\n\r")
	f.Fuzz(func(t *testing.T, stream string) {
		const limit = 256
		id := json.RawMessage("7")
		want, found := "", false
		for _, message := range messagesOf(stream) {
			if isResponseTo([]byte(message), id) {
				want, found = message, true
				break
			}
		}
		got, err := ReadSSEResponse(strings.NewReader(stream), id, limit)
		switch {
		case err == nil && (!found || string(got) != want):
			t.Fatalf("got %q, want %q", got, want)
		case err != nil && found && len(stream) <= limit:
			t.Fatalf("got the error %v, want %q", err, want)
		case len(got) > limit:
			t.Fatalf("got %d bytes, the limit is %d", len(got), limit)
		}
	})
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
