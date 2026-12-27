//go:build race

package tui

// raceBuild reports a test binary built with the race detector, under which
// the per-rune work of the frame sweep is several times slower.
const raceBuild = true
