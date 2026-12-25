package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/serve"
)

// adoptedDoor mounts the real serve handler over a real configHost on an
// adopted host; every request is authenticated as ops (platform-eng, which
// the installed roles let apply and pull).
func adoptedDoor(t *testing.T, ctl string) *httptest.Server {
	t.Helper()
	logger := obs.New(io.Discard, slog.LevelDebug, obs.FormatText)
	srv, err := serve.New(serve.Config{
		Auth: staticAuth{opsInvoker}, Host: &runHost{controlLog: ctl, logger: logger},
		Config: &configHost{controlLog: ctl, logger: logger}, LogDir: t.TempDir(), ControlLog: ctl,
		MaxConcurrentRuns: 1, ServerHost: "127.0.0.1:0", Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return hs
}

func doAdopted(t *testing.T, method, url, body string, hdr map[string]string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer x")
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(raw)
}

func TestPullRefusesInAnAdoptedLineage(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	t.Run("no signing", func(t *testing.T) {
		h := adoptedRoot(t)
		for _, req := range []pullRequest{
			{ControlLog: h.Ctl},
			{ControlLog: h.Ctl, Authorize: true, Invoker: edgeInvoker},
			{ControlLog: h.Ctl, Authorize: true, Invoker: opsInvoker},
		} {
			out := pullConfig(req)
			if out.Kind != pullAdopted || out.Snapshot.Hash != "" || out.Snapshot.Files != nil {
				t.Fatalf("authorize=%v: kind %d snapshot %+v", req.Authorize, out.Kind, out.Snapshot)
			}
		}
	})
	t.Run("signing pair present", func(t *testing.T) {
		h := adoptedRoot(t)
		dropSigningPair(t, h.Ctl)
		for _, authorize := range []bool{false, true} {
			out := pullConfig(pullRequest{ControlLog: h.Ctl, Authorize: authorize, Invoker: edgeInvoker})
			if out.Kind != pullAdopted {
				t.Fatalf("authorize=%v: kind %d, want pullAdopted decided before the signing state", authorize, out.Kind)
			}
		}
	})
	t.Run("unauthorized keeps its place", func(t *testing.T) {
		h := adoptedRoot(t)
		if out := pullConfig(pullRequest{ControlLog: h.Ctl, Authorize: true, Invoker: outsider}); out.Kind != pullRefused {
			t.Fatalf("kind %d, want pullRefused", out.Kind)
		}
	})
}

func TestServeAnswers422WhenAdopted(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	h := adoptedRoot(t)
	hs := adoptedDoor(t, h.Ctl)
	before := factsOf(t, h, h.Ctl)

	for _, path := range []string{"/v1/config", "/v1/config/hash"} {
		code, hdr, body := doAdopted(t, http.MethodGet, hs.URL+path, "", nil)
		if code != http.StatusUnprocessableEntity || strings.TrimSpace(body) != apiclient.PullBodyAdopted {
			t.Fatalf("%s: %d %q", path, code, body)
		}
		if hdr.Get("ETag") != "" || hdr.Get("Retry-After") != "" {
			t.Fatalf("%s: headers %v", path, hdr)
		}
	}

	bundle, err := config.ReadBundle(pullSample(t))
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string, len(bundle))
	for rel, data := range bundle {
		files[rel] = string(data)
	}
	raw, _ := json.Marshal(map[string]any{"files": files})
	n := len(controlEvents(t, h.Ctl))
	code, _, body := doAdopted(t, http.MethodPost, hs.URL+"/v1/config/apply", string(raw), map[string]string{"If-Match": h.Hash})
	var res apiclient.ApplyResult
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("%d %q: %v", code, body, err)
	}
	if code != http.StatusUnprocessableEntity || res.Status != apiclient.ApplyRejected || res.ReasonCode != control.CodeConfigAdopted || res.Reason != msgAdoptedLineage {
		t.Fatalf("apply: %d %+v", code, res)
	}
	if res.ConfigHash == "" || res.Head == nil {
		t.Fatalf("apply refusal must carry config_hash and head: %+v", res)
	}
	if evs := controlEvents(t, h.Ctl); len(evs) != n+1 {
		t.Fatalf("apply refusal recorded %d events", len(evs)-n)
	} else if e := evs[n]; e.Action != "apply" || e.Outcome != "refused" || e.Reason == nil || e.Reason.Code != control.CodeConfigAdopted {
		t.Fatalf("recorded %+v", e)
	}

	grantBody := func(accept string) string {
		b := map[string]any{"kind": "tool", "agent": "coder", "resource": "wiki", "tools": []string{"find"}, "exec_args": []string{}}
		if accept != "" {
			b["accept"] = accept
		}
		raw, _ := json.Marshal(b)
		return string(raw)
	}
	for _, phase := range []struct {
		name, accept string
		hdr          map[string]string
	}{
		{"disclose", "", nil},
		{"accept", "sha256:" + strings.Repeat("a", 64), map[string]string{"If-Match": h.Hash}},
	} {
		n := len(controlEvents(t, h.Ctl))
		code, _, body := doAdopted(t, http.MethodPost, hs.URL+"/v1/config/grant", grantBody(phase.accept), phase.hdr)
		var g apiclient.GrantResult
		if err := json.Unmarshal([]byte(body), &g); err != nil {
			t.Fatalf("%s: %d %q: %v", phase.name, code, body, err)
		}
		if code != http.StatusUnprocessableEntity || g.Outcome != apiclient.GrantRefused || g.Reason != control.CodeConfigAdopted {
			t.Fatalf("%s: %d %+v", phase.name, code, g)
		}
		if evs := controlEvents(t, h.Ctl); len(evs) != n+1 || evs[n].Outcome != "refused" || evs[n].Reason == nil || evs[n].Reason.Code != control.CodeConfigAdopted {
			t.Fatalf("%s: recorded %d events", phase.name, len(evs)-n)
		}
	}
	assertUntouched(t, h, before)
}

func TestApplyViaServerPrintsTheAdoptedRefusal(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "tok")
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	h := adoptedRoot(t)
	hs := adoptedDoor(t, h.Ctl)
	// The wire answer the client prints from: 422 rejected carrying the code.
	bundle, err := config.ReadBundle(pullSample(t))
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string, len(bundle))
	for rel, data := range bundle {
		files[rel] = string(data)
	}
	raw, _ := json.Marshal(map[string]any{"files": files})
	wc, _, wb := doAdopted(t, http.MethodPost, hs.URL+"/v1/config/apply", string(raw), map[string]string{"If-Match": h.Hash})
	var wres apiclient.ApplyResult
	if err := json.Unmarshal([]byte(wb), &wres); err != nil || wc != http.StatusUnprocessableEntity || wres.Status != apiclient.ApplyRejected || wres.ReasonCode != control.CodeConfigAdopted {
		t.Fatalf("wire answer %d %q (%v)", wc, wb, err)
	}
	var out bytes.Buffer
	code := cmdApply([]string{"--config", pullSample(t), "--server", hs.URL, "--token", "tok", "--if-installed", h.Hash}, &out)
	if code != 1 || !strings.Contains(out.String(), "apply: "+msgAdoptedLineage) {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
}

func TestConfigPullLocalRefusesWhenAdopted(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	h := adoptedRoot(t)
	dest := filepath.Join(t.TempDir(), "out")
	var out bytes.Buffer
	code := cmdConfigPull([]string{"--control-log", h.Ctl, "--out", dest}, &out)
	if code != 1 || !strings.Contains(out.String(), "config pull: "+apiclient.PullBodyAdopted) {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if _, err := os.Stat(dest); err == nil {
		t.Fatal("--out wrote something")
	}
}
