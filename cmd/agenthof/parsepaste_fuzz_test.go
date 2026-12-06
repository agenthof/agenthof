package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
)

// pasteOracleServer is the oracle's own decode of one pasted server, kept
// separate from parsePaste's types so the check does not share its decode.
type pasteOracleServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
}

// pasteOracleSelect independently picks the server parsePaste should use:
// the sole server of a non-empty "mcpServers" wrapper, else the bare object.
// ok is false when the input is not an acceptable paste.
func pasteOracleSelect(data []byte) (srv pasteOracleServer, ok bool) {
	var w struct {
		Servers map[string]pasteOracleServer `json:"mcpServers"`
	}
	if json.Unmarshal(data, &w) == nil && len(w.Servers) > 0 {
		if len(w.Servers) != 1 {
			return srv, false
		}
		for _, s := range w.Servers {
			return s, s.Command != ""
		}
	}
	if json.Unmarshal(data, &srv) != nil {
		return srv, false
	}
	return srv, srv.Command != ""
}

// FuzzParsePaste: parsePaste never panics, and on success the argv is the
// command followed by its args and the env names are exactly the sorted key
// set of the selected server's env object (values dropped). Names may contain
// '=': the registry validates them later, so the target does not reject them.
func FuzzParsePaste(f *testing.F) {
	f.Add([]byte(`{"command":"npx","args":["-y","server"],"env":{"API_KEY":"x"}}`))
	f.Add([]byte(`{"mcpServers":{"one":{"command":"srv","args":["a"],"env":{"B":"x","A":"x"}}}}`))
	f.Add([]byte(`{"mcpServers":{"one":{"command":"a"},"two":{"command":"b"}}}`))
	f.Add([]byte(`{"command":"srv","env":{"A=B":"x"}}`))
	f.Add([]byte(`{"command":""}`))
	f.Add([]byte(`{"mcpServers":{}}`))
	f.Add([]byte(``))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		argv, names, err := parsePaste(bytes.NewReader(data))
		if err != nil {
			return
		}
		srv, ok := pasteOracleSelect(data)
		if !ok {
			t.Fatalf("parsePaste accepted %q but the independent decode rejects it", data)
		}
		wantArgv := append([]string{srv.Command}, srv.Args...)
		if !slices.Equal(argv, wantArgv) {
			t.Fatalf("argv = %q, want %q", argv, wantArgv)
		}
		var wantNames []string
		for k := range srv.Env {
			wantNames = append(wantNames, k)
		}
		slices.Sort(wantNames)
		if !slices.Equal(names, wantNames) {
			t.Fatalf("envNames = %q, want %q", names, wantNames)
		}
	})
}

// TestParsePasteFuzzValidSeedsAccepted pins that the accepting seeds are accepted.
func TestParsePasteFuzzValidSeedsAccepted(t *testing.T) {
	for _, s := range []string{
		`{"command":"npx","args":["-y","server"],"env":{"API_KEY":"x"}}`,
		`{"mcpServers":{"one":{"command":"srv","args":["a"],"env":{"B":"x","A":"x"}}}}`,
		`{"command":"srv","env":{"A=B":"x"}}`,
	} {
		if _, _, err := parsePaste(bytes.NewReader([]byte(s))); err != nil {
			t.Errorf("parsePaste(%q): %v", s, err)
		}
	}
}
