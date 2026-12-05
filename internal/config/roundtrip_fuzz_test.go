package config

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
)

const (
	rtLogID = "00112233445566778899aabbccddeeff"
	rtHash  = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rtKeyID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// rtSigB64 is base64 of a 64-byte signature, the length a parsed file demands.
var rtSigB64 = base64.StdEncoding.EncodeToString(make([]byte, 64))

// rtPayload is a well-formed six-line signed payload.
func rtPayload() []byte {
	return []byte(SignatureFormatV1 + "\nhash: " + rtHash + "\nlog_id: " + rtLogID +
		"\nversion: 7\ninstalled_at: 2026-12-05T10:00:00Z\nkey_id: " + rtKeyID + "\n")
}

// FuzzParseVerifyFloor holds ParseVerifyFloor to its inverse VerifyFloorBytes:
// whatever parses re-renders to the identical bytes, and any grammar-valid
// (log_id, version) survives a render-then-parse round trip.
func FuzzParseVerifyFloor(f *testing.F) {
	f.Add(VerifyFloorBytes(rtLogID, 7), rtLogID, 7)
	f.Add([]byte{}, "", 0)
	f.Add([]byte(rtLogID+" 07\n"), "short", -1)
	f.Add([]byte(rtLogID+" 7"), rtLogID, 1)
	f.Fuzz(func(t *testing.T, data []byte, id string, v int) {
		// Raw bytes: no panic; success implies exact re-render.
		if gid, gv, err := ParseVerifyFloor(data); err == nil {
			if !bytes.Equal(VerifyFloorBytes(gid, gv), data) {
				t.Fatalf("parsed (%q,%d) from %q but re-renders to %q", gid, gv, data, VerifyFloorBytes(gid, gv))
			}
		}
		// Round-trip inverse on grammar-valid inputs.
		if logIDRE.MatchString(id) && v >= 1 {
			gid, gv, err := ParseVerifyFloor(VerifyFloorBytes(id, v))
			if err != nil || gid != id || gv != v {
				t.Fatalf("round trip (%q,%d) -> (%q,%d,%v)", id, v, gid, gv, err)
			}
		}
	})
}

// FuzzParseSignatureFile holds ParseSignatureFile to its inverse
// SignatureFileBytes: a file built from (payload, sig) that parses yields the
// same payload and signature, and any parsed file re-renders byte for byte.
func FuzzParseSignatureFile(f *testing.F) {
	f.Add(SignatureFileBytes(rtPayload(), rtSigB64), rtPayload(), rtSigB64)
	f.Add([]byte{}, []byte{}, "")
	valid := SignatureFileBytes(rtPayload(), rtSigB64)
	f.Add(valid[:len(valid)/2], []byte("not a payload\n"), "x")
	f.Fuzz(func(t *testing.T, data, payload []byte, sig string) {
		if got, err := ParseSignatureFile(data); err == nil {
			if !bytes.Equal(SignatureFileBytes(got.Payload, got.Sig), data) {
				t.Fatalf("parsed file re-renders to %q, want %q", SignatureFileBytes(got.Payload, got.Sig), data)
			}
			checkSigFields(t, got)
		}
		got, err := ParseSignatureFile(SignatureFileBytes(payload, sig))
		if err != nil {
			return
		}
		if !bytes.Equal(got.Payload, payload) || got.Sig != sig {
			t.Fatalf("round trip (%q,%q) -> (%q,%q)", payload, sig, got.Payload, got.Sig)
		}
		checkSigFields(t, got)
	})
}

// checkSigFields asserts the parsed fields are the payload's lines.
func checkSigFields(t *testing.T, got SignatureFile) {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(string(got.Payload), "\n"), "\n")
	if len(lines) != 6 || lines[1] != "hash: "+got.Hash || lines[2] != "log_id: "+got.LogID ||
		lines[4] != "installed_at: "+got.InstalledAt || lines[5] != "key_id: "+got.KeyID {
		t.Fatalf("fields %+v disagree with payload %q", got, got.Payload)
	}
	if lines[3] != "version: "+strconv.Itoa(got.Version) {
		t.Fatalf("version %d disagrees with payload line %q", got.Version, lines[3])
	}
	if raw, err := base64.StdEncoding.DecodeString(got.Sig); err != nil || len(raw) != 64 {
		t.Fatalf("accepted sig %q is not base64 of 64 bytes", got.Sig)
	}
}

// TestParseSignatureFileValidSeedAccepted pins the accepting seed: a fuzz
// target whose valid seed is rejected would never reach its field checks.
func TestParseSignatureFileValidSeedAccepted(t *testing.T) {
	got, err := ParseSignatureFile(SignatureFileBytes(rtPayload(), rtSigB64))
	if err != nil {
		t.Fatalf("valid seed rejected: %v", err)
	}
	checkSigFields(t, got)
	if _, _, err := ParseVerifyFloor(VerifyFloorBytes(rtLogID, 7)); err != nil {
		t.Fatalf("valid floor seed rejected: %v", err)
	}
}
