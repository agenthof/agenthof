package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// signedDualCard builds a curator-signed card carrying the agent extension AND
// the distribution extension.
func signedDualCard(t *testing.T, kid string, priv ed25519.PrivateKey, agentParams, distParams map[string]any) []byte {
	t.Helper()
	body := map[string]any{
		"name":    "Triage Bot",
		"version": "1.2.0",
		"capabilities": map[string]any{"extensions": []any{
			map[string]any{"uri": "https://agenthof.dev/ext/agent/v1", "params": agentParams},
			map[string]any{"uri": "https://agenthof.dev/ext/distribution/v1", "params": distParams},
		}},
	}
	canon, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	ph, _ := json.Marshal(map[string]any{"alg": "EdDSA", "kid": kid})
	p := enc.EncodeToString(ph)
	sig := ed25519.Sign(priv, []byte(p+"."+enc.EncodeToString(canon)))
	body["signatures"] = []any{map[string]any{"protected": p, "signature": enc.EncodeToString(sig)}}
	out, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEnrollRecordsRegistryForm(t *testing.T) {
	e := newEnrollEnv(t, true)
	reg := "ghcr.io/agenthof/triage@sha256:" + strings.Repeat("e", 64)
	agentParams := map[string]any{"artifact": e.art, "interface": "a2a", "model": "fast"}
	if err := os.WriteFile(e.card, signedDualCard(t, "curator", e.priv, agentParams, map[string]any{"registry": reg}), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := e.run(opsFlags...)
	if code != 0 {
		t.Fatalf("inspect: code=%d stderr=%s", code, stderr)
	}
	// The pull form is disclosed, and both supervisor-mapping forms are shown
	// (the build artifact and the registry ref).
	if !strings.Contains(stdout, reg) {
		t.Fatalf("disclosure/next-steps omit the registry pull form:\n%s", stdout)
	}
	if !strings.Contains(stdout, e.art) {
		t.Fatalf("next-steps omit the build mapping form:\n%s", stdout)
	}

	digest := takeDigest(t, stdout)
	if code, _, stderr := e.run(append(opsFlags, "--accept", digest)...); code != 0 {
		t.Fatalf("accept: code=%d stderr=%s", code, stderr)
	}

	b, err := os.ReadFile(filepath.Join(e.cfg, "agents", "triage.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "registry: "+reg) {
		t.Fatalf("agent file lacks the registry form:\n%s", string(b))
	}

	ev := e.last(t)
	if ev.Action != "enroll" || ev.Outcome != "success" || ev.Enroll == nil || ev.Enroll.Registry != reg {
		t.Fatalf("enroll event lacks the registry form: %+v", ev.Enroll)
	}
}

func TestEnrollWithoutRegistryUnchanged(t *testing.T) {
	// A card with no distribution extension writes no registry key (omitempty)
	// and records none.
	e := newEnrollEnv(t, true) // default card = agent extension only
	code, stdout, stderr := e.run(opsFlags...)
	if code != 0 {
		t.Fatalf("inspect: code=%d stderr=%s", code, stderr)
	}
	digest := takeDigest(t, stdout)
	if code, _, stderr := e.run(append(opsFlags, "--accept", digest)...); code != 0 {
		t.Fatalf("accept: code=%d stderr=%s", code, stderr)
	}
	b, err := os.ReadFile(filepath.Join(e.cfg, "agents", "triage.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "registry:") {
		t.Fatalf("agent file holds a registry form nobody declared:\n%s", string(b))
	}
	if ev := e.last(t); ev.Enroll == nil || ev.Enroll.Registry != "" {
		t.Fatalf("enroll event carries an unexpected registry: %+v", ev.Enroll)
	}
	// Byte level: the omitempty field leaves no "registry" key in the ledger.
	rawLog, err := os.ReadFile(e.log)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawLog), `"registry"`) {
		t.Fatalf("control ledger carries a registry key nobody declared:\n%s", rawLog)
	}
}
