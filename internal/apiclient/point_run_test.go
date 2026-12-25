package apiclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func pointRunServer(t *testing.T, status int, body string, hdr map[string]string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/points/runs/r-0a1" || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "bad request", http.StatusTeapot)
			return
		}
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, "tok", nil)
}

const goodPointRun = `{"point":"p1","run_id":"r-0a1","witnessed":{"label":"witnessed","integrity":"intact","role":"analyst","workflow":"report","receipts":0,"refusals":0,"suppression_recorded":false,"child_refusals":2,"closed":false},"reported":{"label":"reported","status":"not yet reported","held_lines":0},"future_field":1}`

func TestReadPointRunDecodes(t *testing.T) {
	v, err := pointRunServer(t, 200, goodPointRun, nil).ReadPointRun(context.Background(), "r-0a1")
	if err != nil {
		t.Fatal(err)
	}
	if v.Point != "p1" || v.Witnessed.ChildRefusals != 2 || v.Reported.Status != PointReportedNotYet {
		t.Errorf("view = %+v", v)
	}
}

func TestReadPointRunMapsStatuses(t *testing.T) {
	ctx := context.Background()
	if _, err := pointRunServer(t, 403, "forbidden\n", nil).ReadPointRun(ctx, "r-0a1"); !errors.Is(err, ErrForbidden) {
		t.Errorf("403: %v", err)
	}
	if _, err := pointRunServer(t, 404, "not found\n", nil).ReadPointRun(ctx, "r-0a1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("404: %v", err)
	}
	if _, err := pointRunServer(t, 401, "unauthorized", nil).ReadPointRun(ctx, "r-0a1"); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("401: %v", err)
	}
	_, err := pointRunServer(t, 503, "busy", map[string]string{"Retry-After": "2"}).ReadPointRun(ctx, "r-0a1")
	var re *RetryableError
	if !errors.As(err, &re) || re.Code != 503 || re.RetryAfter != 2*time.Second {
		t.Errorf("503: %v", err)
	}
	var se *StatusError
	if _, err := pointRunServer(t, 500, "boom", nil).ReadPointRun(ctx, "r-0a1"); !errors.As(err, &se) || se.Code != 500 {
		t.Errorf("500: %v", err)
	}
}

func TestReadPointRunFailsClosedOnBadBody(t *testing.T) {
	for name, body := range map[string]string{
		"not json":   "<html>",
		"trailing":   goodPointRun + `{}`,
		"empty":      `{}`,
		"no reports": `{"point":"p1","run_id":"r-0a1","witnessed":{"label":"witnessed"}}`,
	} {
		if _, err := pointRunServer(t, 200, body, nil).ReadPointRun(context.Background(), "r-0a1"); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}
