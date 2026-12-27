package tui

import (
	"strings"

	"github.com/mattn/go-runewidth"
)

// cellCond measures with East-Asian-ambiguous runes counted as two cells, the
// wider of the two ways a terminal may draw them.
var cellCond = &runewidth.Condition{EastAsianWidth: true}

// runeCells is the number of terminal cells one rune can occupy. It never
// undercounts: wide and ambiguous runes are two, and every other rune
// (combining marks and joiners included) is at least one, so a row measured
// with it is never wider on screen than it measures. Runes are summed one by
// one with no grapheme clustering, because a terminal draws a run of leading
// jamo or of emoji with a text-style selector cell by cell, not as one
// cluster.
func runeCells(r rune) int {
	return max(cellCond.RuneWidth(r), 1)
}

// cellWidth is the conservative on-screen width of s, in terminal cells.
func cellWidth(s string) int {
	n := 0
	for _, r := range s {
		n += runeCells(r)
	}
	return n
}

// truncateCells cuts s to at most w cells, ending in tail when it was cut. The
// tail is counted in the same measure.
func truncateCells(s string, w int, tail string) string {
	if cellWidth(s) <= w {
		return s
	}
	budget := w - cellWidth(tail)
	if budget < 0 {
		return ""
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		c := runeCells(r)
		if used+c > budget {
			break
		}
		b.WriteRune(r)
		used += c
	}
	return b.String() + tail
}

// wrapCells splits s into pieces of at most w cells each, breaking mid-word.
func wrapCells(s string, w int) []string {
	w = max(w, 2) // a two-cell rune must always fit a piece
	var out []string
	var b strings.Builder
	used := 0
	for _, r := range s {
		c := runeCells(r)
		if used+c > w {
			out = append(out, b.String())
			b.Reset()
			used = 0
		}
		b.WriteRune(r)
		used += c
	}
	return append(out, b.String())
}
