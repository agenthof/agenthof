package tui

import (
	"strings"

	"github.com/mattn/go-runewidth"
)

// The measure in this file is the viewer's estimate of how many terminal cells
// text takes. It decides where a row is cut and where prose breaks, and
// nothing more. It is not a bound: a terminal draws by its own width table,
// which differs between terminals and Unicode versions, and no table here can
// be sure to match it. What keeps a row on one screen row, and untrusted text
// out of column 0, is that the viewer emits its own rows unwrapped (see frame)
// with the terminal's autowrap off (see Run); a wrong estimate costs a row its
// tail at the right edge, or leaves it short of the edge.

// cellCond measures with East-Asian-ambiguous runes counted as two cells, the
// wider of the two ways a terminal may draw them.
var cellCond = &runewidth.Condition{EastAsianWidth: true}

// wideFloor is the first rune the Unicode width tables mark wide. Below it a
// rune is narrow, zero-width or ambiguous in the tables in common use, and
// cellCond counts the ambiguous ones as two.
const wideFloor = 0x1100

// runeCells is the number of terminal cells one rune is estimated to take.
// The estimate leans wide, so that a row is more likely cut early than drawn
// past the edge: every rune at or above wideFloor counts two, and every rune
// below it at least one (combining marks included). Runes are summed one by
// one, with no grapheme clustering.
func runeCells(r rune) int {
	if r >= wideFloor {
		return 2
	}
	return max(cellCond.RuneWidth(r), 1)
}

// cellWidth is the estimated on-screen width of s, in terminal cells.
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
