// Package strictjson rejects ambiguous JSON encodings (duplicate or
// case-variant object keys, trailing input, excessive nesting, invalid UTF-8,
// oversized payloads, and unknown fields) before typed decoding.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// MaxBytes bounds any JSON payload accepted by strictjson.
const MaxBytes = 64 << 10

// MaxDepth bounds JSON container nesting to prevent stack/CPU abuse.
const MaxDepth = 32

// Value parses raw JSON while rejecting duplicate keys (including case
// variants such as "target" and "Target"), trailing tokens, excessive nesting,
// and invalid UTF-8. Numbers remain exact json.Number values.
func Value(raw []byte) (any, error) {
	return value(raw, MaxBytes)
}

func value(raw []byte, limit int) (any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid UTF-8 JSON")
	}
	if len(raw) == 0 || len(raw) > limit {
		return nil, errors.New("JSON size outside limits")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := readValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return val, nil
}

func readValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, errors.New("JSON nesting limit exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kt.(string)
			if !ok {
				return nil, errors.New("object key is not a string")
			}
			norm := strings.ToLower(key)
			if seen[norm] {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[norm] = true
			v, err := readValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = v
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		var arr []any
		for dec.More() {
			v, err := readValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON closing delimiter")
	}
}

// Decode requires raw to be a single valid JSON object with no duplicate or
// case-variant keys, no unknown fields, and valid UTF-8, then unmarshals into dst.
func Decode(raw []byte, dst any) error {
	return DecodeBounded(raw, dst, MaxBytes)
}

// DecodeBounded permits a separate limit for local state containing multiple
// independently bounded messages. Network inputs use Decode.
func DecodeBounded(raw []byte, dst any, limit int) error {
	val, err := value(raw, limit)
	if err != nil {
		return err
	}
	if _, ok := val.(map[string]any); !ok {
		return errors.New("arguments must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}
