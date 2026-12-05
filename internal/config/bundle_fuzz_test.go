package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzValidBundlePath checks the success invariant of ValidBundlePath: every
// accepted path is lexically contained in the bundle root and has exactly the
// shape the enumeration reads. This is a lexical check only (Join+Rel, not
// filepath.Localize) — it states "what the enumeration reads", NOT symlink
// safety; a symlink inside the bundle is outside this predicate's scope.
func FuzzValidBundlePath(f *testing.F) {
	for _, s := range []string{
		"agents/x.yaml", "gateway.yaml", "roles/.x.yml", "../etc", "/x",
		"agents//x.yaml", "agents/../x.yaml", "agents/..yaml", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, rel string) {
		if !ValidBundlePath(rel) {
			return
		}
		const root = "/bundle-root"
		got, err := filepath.Rel(root, filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("accepted %q: Rel failed: %v", rel, err)
		}
		// "..yaml" is a legal name, so test the path element, not a string prefix.
		if got == ".." || strings.HasPrefix(got, ".."+string(filepath.Separator)) || filepath.IsAbs(got) {
			t.Fatalf("accepted %q escapes root: %q", rel, got)
		}
		if got != filepath.FromSlash(rel) {
			t.Fatalf("accepted %q is not clean: joins to %q", rel, got)
		}
		if rel == "gateway.yaml" {
			return
		}
		if strings.Count(rel, "/") != 1 {
			t.Fatalf("accepted %q: want exactly one slash", rel)
		}
		group, name, _ := strings.Cut(rel, "/")
		if group != "agents" && group != "workflows" && group != "roles" {
			t.Fatalf("accepted %q: unknown group %q", rel, group)
		}
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			t.Fatalf("accepted %q: bad extension", rel)
		}
		if name == "" || strings.ContainsAny(name, "\\\x00") || utf8.RuneCountInString(name) > 200 {
			t.Fatalf("accepted %q: bad name", rel)
		}
	})
}

// fuzzFilesOracle is an independent restatement of the files/v1 canon:
// agents/, workflows/, roles/ keys each sorted, then gateway.yaml; each file
// contributes sha256(path) || sha256(bytes) to one outer sha256.
func fuzzFilesOracle(files map[string][]byte) string {
	var order []string
	for _, g := range []string{"agents", "workflows", "roles"} {
		var ks []string
		for k := range files {
			if strings.HasPrefix(k, g+"/") {
				ks = append(ks, k)
			}
		}
		sort.Strings(ks)
		order = append(order, ks...)
	}
	if _, ok := files["gateway.yaml"]; ok {
		order = append(order, "gateway.yaml")
	}
	var buf []byte
	for _, k := range order {
		p := sha256.Sum256([]byte(k))
		b := sha256.Sum256(files[k])
		buf = append(buf, p[:]...)
		buf = append(buf, b[:]...)
	}
	sum := sha256.Sum256(buf)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// FuzzHashFiles builds a proposal from fuzzed names/bytes — valid-shaped keys
// plus, when sel asks, deliberately invalid ones so the error branch is
// reached — and checks HashFiles against the independent oracle.
func FuzzHashFiles(f *testing.F) {
	f.Add("a", "b", "c", []byte("x"), []byte("y"), uint8(0), "../escape.yaml")
	f.Add("a", "b", "c", []byte(""), []byte("y"), uint8(1), "../escape.yaml")
	f.Add("a", "a", "b", []byte("x"), []byte("x"), uint8(2), "roles/x/y.yaml")
	f.Add("n/x", "", "z", []byte("x"), []byte(nil), uint8(3), "")
	f.Add("a", "b", "c", []byte("x"), []byte("y"), uint8(7), "/x")
	f.Fuzz(func(t *testing.T, n0, n1, n2 string, d0, d1 []byte, sel uint8, bad string) {
		groups := [3]string{"agents", "workflows", "roles"}
		names := [3]string{n0, n1, n2}
		datas := [3][]byte{d0, d1, append(append([]byte{}, d0...), d1...)}
		files := map[string][]byte{}
		for i, n := range names {
			files[groups[i%3]+"/"+n+".yaml"] = datas[i]
		}
		if sel&1 != 0 {
			files["gateway.yaml"] = d1
		}
		if sel&2 != 0 {
			files["../"+bad] = d0 // always-invalid key: traversal
		}
		if sel&4 != 0 {
			files[bad] = d1 // fuzzed raw key; may or may not be valid
		}

		anyInvalid := false
		for k := range files {
			if !ValidBundlePath(k) {
				anyInvalid = true
			}
		}

		got, err := HashFiles(files)
		if anyInvalid {
			if err == nil {
				t.Fatalf("HashFiles accepted a proposal holding an invalid key")
			}
			// The text must not depend on the keys at all: a short key like "a"
			// is a substring of any English message, so compare against the
			// message for a fixed invalid key instead of searching for keys.
			_, base := HashFiles(map[string][]byte{"../x": nil})
			if base == nil || err.Error() != base.Error() {
				t.Fatalf("error text varies with the proposal: %v vs %v", err, base)
			}
			return
		}
		if err != nil {
			t.Fatalf("HashFiles rejected an all-valid proposal: %v", err)
		}
		if want := fuzzFilesOracle(files); got != want {
			t.Fatalf("HashFiles = %s, independent oracle = %s", got, want)
		}
		clone := make(map[string][]byte, len(files))
		for k, v := range files {
			clone[k] = bytes.Clone(v)
		}
		again, err := HashFiles(clone)
		if err != nil || again != got {
			t.Fatalf("HashFiles not deterministic: %q vs %q (%v)", got, again, err)
		}
	})
}

// TestBundleFuzzValidSeedsAccepted pins that the accepting seeds are accepted,
// so the success-path oracles above are not vacuous.
func TestBundleFuzzValidSeedsAccepted(t *testing.T) {
	for _, p := range []string{"agents/x.yaml", "gateway.yaml", "roles/.x.yml"} {
		if !ValidBundlePath(p) {
			t.Errorf("ValidBundlePath(%q) = false, want true", p)
		}
	}
	if _, err := HashFiles(map[string][]byte{"agents/a.yaml": []byte("x"), "workflows/b.yaml": []byte("y"), "gateway.yaml": []byte("z")}); err != nil {
		t.Fatalf("HashFiles on valid keys: %v", err)
	}
}
