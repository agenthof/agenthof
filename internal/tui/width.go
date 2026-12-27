package tui

import (
	"strings"

	"github.com/mattn/go-runewidth"
)

// cellCond measures with East-Asian-ambiguous runes counted as two cells, the
// wider of the two ways a terminal may draw them.
var cellCond = &runewidth.Condition{EastAsianWidth: true}

// wideFloor is the first rune that can be drawn wide, or take part in a
// cluster that is. Everything below it (ASCII, Latin, combining marks) is
// narrow or zero-width in every width table.
const wideFloor = 0x1100

// runeCells is the number of terminal cells one rune is charged. Every rune at
// or above wideFloor is charged two, whatever any width table says, so the
// charge never falls below the cell width a terminal with a newer Unicode
// table gives it nor below the grapheme-cluster width the viewport's own
// re-wrap uses. Below wideFloor it is at least one (combining marks and
// joiners included). It may over-count, which only truncates a row early. A
// row cut to the viewport width by this measure is therefore never re-wrapped,
// so no continuation row can start at column 0. Runes are summed one by one
// with no grapheme clustering.
func runeCells(r rune) int {
	if r >= wideFloor {
		return 2
	}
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
