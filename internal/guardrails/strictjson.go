package guardrails

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

// requireUnambiguousJSON rejects a request that another JSON parser could read
// differently. The policy checks the parsed request, but the upstream server
// parses the original bytes. encoding/json matches struct fields in any letter
// case and keeps the last of two equal keys. Other parsers may not, and would
// then run a call that the policy never saw.
func requireUnambiguousJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("body is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return checkKeys(decoder, true)
}

func checkKeys(decoder *json.Decoder, envelope bool) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]struct{}{}
	for decoder.More() {
		if delim == '{' {
			token, err = decoder.Token()
			if err != nil {
				return err
			}
			key, _ := token.(string)
			if _, duplicate := seen[key]; duplicate {
				return errors.New("duplicate object key")
			}
			seen[key] = struct{}{}
			if envelope {
				switch key {
				case "jsonrpc", "method", "id", "params":
				default:
					return errors.New("unknown field in request")
				}
			}
		}
		if err := checkKeys(decoder, false); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}
