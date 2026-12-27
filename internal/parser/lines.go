package parser

import (
	"bytes"
	"encoding/json"
)

type lineIndex struct {
	fields          map[string]int
	securitySchemes map[string]int
	skills          []int
	interfaces      []int
}

func indexLines(data []byte) lineIndex {
	idx := lineIndex{
		fields:          make(map[string]int),
		securitySchemes: make(map[string]int),
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return idx
	}

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return idx
		}
		key, ok := keyTok.(string)
		if !ok {
			return idx
		}
		idx.fields[key] = lineAt(data, dec.InputOffset())

		switch key {
		case "securitySchemes":
			if err := readObjectKeyLines(dec, data, idx.securitySchemes); err != nil {
				return idx
			}
		case "skills":
			lines, err := readArrayElementLines(dec, data)
			if err != nil {
				return idx
			}
			idx.skills = lines
		case "additionalInterfaces":
			lines, err := readArrayElementLines(dec, data)
			if err != nil {
				return idx
			}
			idx.interfaces = lines
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return idx
			}
		}
	}

	return idx
}

func readObjectKeyLines(dec *json.Decoder, data []byte, out map[string]int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('{') {
		if tok == json.Delim('[') {
			return skipArrayBody(dec)
		}
		return nil
	}

	for dec.More() {
		nameTok, err := dec.Token()
		if err != nil {
			return err
		}
		if name, ok := nameTok.(string); ok {
			out[name] = lineAt(data, dec.InputOffset())
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func readArrayElementLines(dec *json.Decoder, data []byte) ([]int, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok != json.Delim('[') {
		if tok == json.Delim('{') {
			return nil, skipObjectBody(dec)
		}
		return nil, nil
	}

	var lines []int
	for dec.More() {
		elemTok, err := dec.Token()
		if err != nil {
			return lines, err
		}
		lines = append(lines, lineAt(data, dec.InputOffset()))

		switch elemTok {
		case json.Delim('{'):
			if err := skipObjectBody(dec); err != nil {
				return lines, err
			}
		case json.Delim('['):
			if err := skipArrayBody(dec); err != nil {
				return lines, err
			}
		}
	}
	_, err = dec.Token()
	return lines, err
}

func skipObjectBody(dec *json.Decoder) error {
	for dec.More() {
		if _, err := dec.Token(); err != nil {
			return err
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func skipArrayBody(dec *json.Decoder) error {
	for dec.More() {
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func lineAt(data []byte, offset int64) int {
	if offset < 0 {
		offset = 0
	}
	if int(offset) > len(data) {
		offset = int64(len(data))
	}
	return 1 + bytes.Count(data[:offset], []byte{'\n'})
}
