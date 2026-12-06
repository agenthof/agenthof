package rungateway

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzDecodeAttestation drives decodeAttestation with arbitrary JSON-decoded
// values and an arbitrary declared runtime. Whenever it accepts, the result
// must satisfy every bound validAttestation promises: the runtime is the
// declared one, string fields are within their rune caps and free of control
// characters, and env names have the variable-name shape.
func FuzzDecodeAttestation(f *testing.F) {
	const valid = `{"runtime":"refbridge","session":"s1","command":["srv","--x"],"pid":42,"spawn":1,"credential_env":"TOKEN","env_names":["PATH","TOKEN"],"materialization":"env-at-spawn"}`
	const validExec = `{"runtime":"refexec","session":"s1","command":["ls"],"pid":7,"spawn":1,"env_names":["PATH"],"confiner":"podman","confiner_opts":["no-net"]}`
	// Accept path.
	f.Add([]byte(valid), "refbridge")
	f.Add([]byte(validExec), "refexec")
	// Reject branches.
	f.Add([]byte(valid), "refexec") // runtime != declared
	f.Add([]byte(valid), "nope")    // unknown runtime
	f.Add([]byte("null"), "refbridge")
	f.Add([]byte("[1,2]"), "refbridge")
	f.Add([]byte(`"str"`), "refbridge")
	f.Add([]byte(`{"runtime":"refbridge","session":"`+strings.Repeat("a", 201)+`","command":["srv"],"pid":1,"spawn":1,"credential_env":"T","env_names":[],"materialization":"env-at-spawn"}`), "refbridge")
	f.Add([]byte(`{"runtime":"refbridge","session":"a\u0007b","command":["srv"],"pid":1,"spawn":1,"credential_env":"T","env_names":[],"materialization":"env-at-spawn"}`), "refbridge")
	f.Add([]byte(`{"runtime":"refbridge","session":"s","command":["srv"],"pid":1,"spawn":1,"credential_env":"T","env_names":["9bad"],"materialization":"env-at-spawn"}`), "refbridge")
	f.Add([]byte(`{"runtime":"refbridge","session":"s","command":["srv"],"pid":1.5,"spawn":1}`), "refbridge")

	f.Fuzz(func(t *testing.T, data []byte, declared string) {
		var raw any
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Skip()
		}
		a, err := decodeAttestation(raw, declared)
		if err != nil {
			if a != nil {
				t.Fatalf("error with non-nil attestation: %v", err)
			}
			return
		}
		if a == nil {
			t.Fatal("nil attestation without error")
		}
		if !validAttestation(a, declared) {
			t.Fatalf("accepted attestation fails validAttestation: %+v", a)
		}
		if a.Runtime != declared {
			t.Fatalf("runtime %q != declared %q", a.Runtime, declared)
		}
		check := func(field, s string) {
			if len([]rune(s)) > maxAttestedRunes || hasControl(s) {
				t.Fatalf("%s breaks caps/control rule: %q", field, s)
			}
		}
		check("session", a.Session)
		for _, c := range a.Command {
			check("command", c)
		}
		for _, n := range a.EnvNames {
			if !envNameRE.MatchString(n) || len([]rune(n)) > maxAttestedRunes {
				t.Fatalf("bad env name %q", n)
			}
		}
	})
}

// TestDecodeAttestationValidSeedsAccepted pins that the accepting seeds are accepted.
func TestDecodeAttestationValidSeedsAccepted(t *testing.T) {
	for _, c := range []struct{ doc, rt string }{
		{`{"runtime":"refbridge","session":"s1","command":["srv","--x"],"pid":42,"spawn":1,"credential_env":"TOKEN","env_names":["PATH","TOKEN"],"materialization":"env-at-spawn"}`, "refbridge"},
		{`{"runtime":"refexec","session":"s1","command":["ls"],"pid":7,"spawn":1,"env_names":["PATH"],"confiner":"podman","confiner_opts":["no-net"]}`, "refexec"},
	} {
		var raw any
		if err := json.Unmarshal([]byte(c.doc), &raw); err != nil {
			t.Fatal(err)
		}
		if a, err := decodeAttestation(raw, c.rt); err != nil || a == nil {
			t.Fatalf("valid %s seed rejected: %v", c.rt, err)
		}
	}
}
