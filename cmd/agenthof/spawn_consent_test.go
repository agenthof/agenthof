package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/refspawn"
)

func TestConsentedFormsDualDigest(t *testing.T) {
	build := "sha256:" + strings.Repeat("a", 64)
	regd := "sha256:" + strings.Repeat("b", 64)

	a := config.AgentDef{Provenance: &config.Provenance{
		Image:    "localhost/x@" + build,
		Registry: "ghcr.io/agenthof/x@" + regd,
	}}
	forms := consentedForms(a)

	var oci *refspawn.ExpectedArtifact
	for i := range forms {
		if forms[i].Kind == "oci-image" {
			oci = &forms[i]
		}
	}
	if oci == nil || len(oci.Values) != 2 || !slices.Contains(oci.Values, build) || !slices.Contains(oci.Values, regd) {
		t.Fatalf("the oci-image form must carry both the build and registry digests: %+v", forms)
	}

	// A built-image measurement (build digest) OR a pulled-image measurement
	// (registry digest) is consented; an unrelated digest is refused.
	if !ranConsented("oci-image", []string{build}, forms) {
		t.Fatal("a built-image measurement must be consented")
	}
	if !ranConsented("oci-image", []string{regd}, forms) {
		t.Fatal("a pulled-image measurement must be consented")
	}
	if ranConsented("oci-image", []string{"sha256:" + strings.Repeat("c", 64)}, forms) {
		t.Fatal("an unrelated measurement must be refused")
	}

	// A card with no registry form yields a single oci-image value (unchanged).
	a2 := config.AgentDef{Provenance: &config.Provenance{Image: "localhost/x@" + build}}
	f2 := consentedForms(a2)
	if len(f2) != 1 || len(f2[0].Values) != 1 || f2[0].Values[0] != build {
		t.Fatalf("a no-registry agent must have exactly one oci-image value: %+v", f2)
	}
}
