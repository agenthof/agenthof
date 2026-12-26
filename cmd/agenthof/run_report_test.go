package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestFinishLetsAnInFlightRequestComplete(t *testing.T) {
	fastBackoff(t)
	old := reportInterval
	reportInterval = 5 * time.Millisecond
	t.Cleanup(func() { reportInterval = old })
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 5)
	d, ts := newDoor(t, headAt, 0)
	d.postDelay = 200 * time.Millisecond
	d.postStarted = make(chan struct{}, 1)

	r := startRunReporter(ts.URL, pointTok("pt"), "r-aa", dir)
	select {
	case <-d.postStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the reporter never posted")
	}
	var stderr bytes.Buffer
	r.finish(&stderr)

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancelledPosts != 0 {
		t.Fatalf("%d request(s) were abandoned mid-commit", d.cancelledPosts)
	}
	if d.held != 5 || stderr.Len() != 0 {
		t.Fatalf("held %d, stderr %q", d.held, stderr.String())
	}
}

func TestFinalPassHasASmallFailureBudgetAndNamesTheCause(t *testing.T) {
	fastBackoff(t)
	old := reportInterval
	reportInterval = time.Hour
	t.Cleanup(func() { reportInterval = old })
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 3)
	d, ts := newDoor(t, headAt, 0)
	d.fail = make([]int, 50)
	for i := range d.fail {
		d.fail[i] = 503
	}
	var stderr bytes.Buffer
	startRunReporter(ts.URL, pointTok("pt"), "r-aa", dir).finish(&stderr)
	if d.postCnt != 1+reportFinalRetries {
		t.Fatalf("final pass made %d requests, want %d", d.postCnt, 1+reportFinalRetries)
	}
	got := stderr.String()
	if !strings.Contains(got, "WARN") || !strings.Contains(got, "(control plane unreachable or busy)") || !strings.Contains(got, "agenthof point report r-aa") {
		t.Fatalf("warning: %q", got)
	}
}

func TestFinalPassIsNotSilentWhenSlow(t *testing.T) {
	fastBackoff(t)
	oi, on := reportInterval, reportNoticeAfter
	reportInterval, reportNoticeAfter = time.Hour, 20*time.Millisecond
	t.Cleanup(func() { reportInterval, reportNoticeAfter = oi, on })
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 3)
	d, ts := newDoor(t, headAt, 0)
	d.postDelay = 150 * time.Millisecond
	var stderr bytes.Buffer
	startRunReporter(ts.URL, pointTok("pt"), "r-aa", dir).finish(&stderr)
	if !strings.Contains(stderr.String(), "reporting its ledger to the control plane") || strings.Contains(stderr.String(), "WARN") {
		t.Fatalf("stderr %q", stderr.String())
	}
}

func TestFinishWithNoLedgerSaysNothing(t *testing.T) {
	fastBackoff(t)
	old := reportInterval
	reportInterval = time.Hour
	t.Cleanup(func() { reportInterval = old })
	_, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 1)
	d, ts := newDoor(t, headAt, 0)
	var stderr bytes.Buffer
	startRunReporter(ts.URL, pointTok("pt"), "r-aa", t.TempDir()).finish(&stderr)
	if stderr.Len() != 0 || d.postCnt != 0 {
		t.Fatalf("stderr %q, posts %d", stderr.String(), d.postCnt)
	}
}

func TestNoticeCoversTheWaitForASlowInFlightRequest(t *testing.T) {
	fastBackoff(t)
	oi, on := reportInterval, reportNoticeAfter
	reportInterval, reportNoticeAfter = 5*time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() { reportInterval, reportNoticeAfter = oi, on })
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 3)
	d, ts := newDoor(t, headAt, 0)
	d.postDelay = 300 * time.Millisecond
	d.postStarted = make(chan struct{}, 1)
	r := startRunReporter(ts.URL, pointTok("pt"), "r-aa", dir)
	select {
	case <-d.postStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the reporter never posted")
	}
	var stderr bytes.Buffer
	r.finish(&stderr)
	if !strings.Contains(stderr.String(), "reporting its ledger to the control plane") {
		t.Fatalf("no notice while waiting on the in-flight request: %q", stderr.String())
	}
}
