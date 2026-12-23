// Package origin is the request channel's account of itself: where a run
// or a control action arrived from. It is provenance, not identity and not
// corroboration — the verified invoker is the who; Origin is the way in.
// It also hosts the small stdlib-only helpers every layer shares for text
// that heads for a ledger or a log: Clean, Class (a transport error reduced
// to a stable class) and ScrubError/ScrubRoots (host-layout paths removed).
// It is a leaf package (no imports beyond the standard library) so both
// ledgers, the engine and the API can share one type without the control
// ledger depending on the run engine.
package origin

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Origin is where a request arrived from. ForwardedFor is copied verbatim
// from X-Forwarded-For and is UNVERIFIED: anyone who can reach the server
// can set it. Additive and omitempty wherever it is embedded (Article VI):
// a record with no Origin — every CLI run, every CLI control action —
// serializes exactly as before the field existed.
type Origin struct {
	Via          string `json:"via"` // "api" | "cli"
	RemoteAddr   string `json:"remote_addr,omitempty"`
	ForwardedFor string `json:"forwarded_for,omitempty"` // X-Forwarded-For, UNVERIFIED
	UserAgent    string `json:"user_agent,omitempty"`
	ServerHost   string `json:"server_host,omitempty"`
	// reserved: TLSPeer string — the only field that would be corroboration (an mTLS peer SAN)
}

// fieldMax caps every Origin field, in runes. UserAgent and ForwardedFor
// are attacker-controlled request headers: an uncapped value cannot tear a
// JSONL line (json.Marshal escapes CR/LF) but it can poison a terminal
// render — the exec-argv-forgery class.
const fieldMax = 200

// Sanitized returns a copy of o with every field capped at fieldMax runes
// and every non-printable rune removed. nil stays nil. Every writer
// (engine.Run, engine.RecordRefused, control.Append) applies it at entry,
// so no caller can write an unsanitized Origin.
func (o *Origin) Sanitized() *Origin {
	if o == nil {
		return nil
	}
	c := *o
	c.Via = Clean(c.Via)
	c.RemoteAddr = Clean(c.RemoteAddr)
	c.ForwardedFor = Clean(c.ForwardedFor)
	c.UserAgent = Clean(c.UserAgent)
	c.ServerHost = Clean(c.ServerHost)
	return &c
}

// Clean is the one rule for an untrusted string headed for a ledger, a log
// or an HTTP body: printable runes only (invalid UTF-8 dropped), at most
// fieldMax runes. A string that is already printable and short comes back
// byte-identical.
func Clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if n == fieldMax {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// minRootLen is the shortest root ScrubRoots will act on. A shorter one
// ("a", "..") would match too much ordinary text to be a safe strip.
const minRootLen = 3

// ScrubError renders err with host-layout paths removed, in two passes.
//
// Pass 1 is ScrubRoots over err's message: every bound root formatted into
// the text is removed, together with its spellings and at token boundaries
// only.
//
// Pass 2 is type-driven: every *fs.PathError and *os.LinkError in err's
// chain (Unwrap and Unwrap() []error both followed) whose ABSOLUTE path no
// root covered has that path replaced, as a whole token, by its base name.
// This catches a path wrapped by any caller, ancestors of every root
// included. A nil err renders as "".
func ScrubError(err error, roots ...string) string {
	if err == nil {
		return ""
	}
	// Roots first: they remove every bound root together with the text
	// around it, so the path pass only has to name what no root covered.
	msg := ScrubRoots(err.Error(), roots...)
	var paths []string
	collectPaths(err, &paths)
	// Longest first, so a path that is a prefix of another cannot cut it.
	sort.SliceStable(paths, func(i, j int) bool { return len(paths[i]) > len(paths[j]) })
	for _, p := range paths {
		if p == "" || !filepath.IsAbs(p) {
			continue
		}
		msg = replaceToken(msg, p, relativeTo(p, roots))
	}
	return msg
}

// replaceToken replaces old with repl wherever old stands as a whole path
// token: not preceded by a path-element byte and not followed by one or by a
// separator. A path "/x" therefore never matches inside "agents/x.yaml" or
// "https://h/x/y".
func replaceToken(msg, old, repl string) string {
	var b strings.Builder
	i := 0
	for i < len(msg) {
		j := strings.Index(msg[i:], old)
		if j < 0 {
			break
		}
		at := i + j
		end := at + len(old)
		if boundaryBefore(msg, at) && bareRootEnd(msg, end) && !strings.HasPrefix(msg[end:], string(filepath.Separator)) {
			b.WriteString(msg[i:at])
			b.WriteString(repl)
		} else {
			b.WriteString(msg[i:end])
		}
		i = end
	}
	b.WriteString(msg[i:])
	return b.String()
}

// collectPaths gathers the Path of every *fs.PathError and the Old/New of
// every *os.LinkError reachable from err.
func collectPaths(err error, out *[]string) {
	if err == nil {
		return
	}
	switch e := err.(type) {
	case *fs.PathError:
		*out = append(*out, e.Path)
	case *os.LinkError:
		*out = append(*out, e.Old, e.New)
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		collectPaths(u.Unwrap(), out)
	case interface{ Unwrap() []error }:
		for _, c := range u.Unwrap() {
			collectPaths(c, out)
		}
	}
}

// relativeTo is p relative to the longest of roots containing it, else p's
// base name. A path equal to a root is that root's base name.
func relativeTo(p string, roots []string) string {
	p = filepath.Clean(p)
	best := ""
	for _, r := range roots {
		r = usableRoot(r)
		if r == "" {
			continue
		}
		if strings.HasPrefix(p, r+string(filepath.Separator)) && len(r) > len(best) {
			best = r
		}
	}
	if best != "" {
		return p[len(best)+1:]
	}
	return filepath.Base(p)
}

// usableRoot is root cleaned of trailing separators, or "" when it must not
// be acted on: empty, ".", "/", or shorter than minRootLen.
func usableRoot(root string) string {
	if root == "" {
		return ""
	}
	c := filepath.Clean(root)
	if c == "." || c == string(filepath.Separator) || len(c) < minRootLen {
		return ""
	}
	return c
}

// ScrubRoots strips known roots that are formatted into msg. For each root
// (longest first) both its as-given and its filepath.Clean spelling are
// removed, so a trailing-slash root matches; a caller binds a symlinked
// root's resolved spelling as a further root. A match counts only at a
// path-token boundary — the start of msg, or right after any byte that is
// not a path-element byte (alphanumeric, '_', '-', '.', '/') — so a short
// root such as "logs" never matches inside "catalogs/" or a URL, while a
// root after a newline, quote, bracket, comma and the like is still caught.
// A short single-element RELATIVE root ("config") is also an ordinary word,
// so it alone is matched only at the start or after a space, ':', line break
// or tab, never eating quoted evidence such as `agent "config/reader"`;
// every other root, relative or not, uses the full rule. "root/rest" becomes "rest"; the bare root (or a
// root with nothing after its separator) becomes its base name. Roots that
// are "", ".", "/" or shorter than minRootLen are no-ops. Use ScrubError when an error value is available: it also catches
// paths a message names that no root covers.
func ScrubRoots(msg string, roots ...string) string {
	seen := map[string]bool{}
	var spellings []string
	for _, r := range roots {
		c := usableRoot(r)
		if c == "" {
			continue
		}
		for _, s := range []string{c, strings.TrimRight(r, string(filepath.Separator))} {
			if len(s) >= minRootLen && !seen[s] {
				seen[s] = true
				spellings = append(spellings, s)
			}
		}
	}
	sort.SliceStable(spellings, func(i, j int) bool { return len(spellings[i]) > len(spellings[j]) })
	for _, s := range spellings {
		msg = stripRoot(msg, s)
	}
	return msg
}

// stripRoot removes one root spelling from msg at token boundaries.
func stripRoot(msg, root string) string {
	// A short single-element relative root ("config", "logs") is also an
	// ordinary word in agent and role references; for it alone the boundary
	// is narrowed to start, space, ':' and line breaks/tabs, so quoted
	// evidence such as `agent "config/reader"` survives. Every other root,
	// relative or not, uses the inverted boundary.
	sep := string(filepath.Separator)
	narrow := !filepath.IsAbs(root) && !strings.Contains(root, sep) && len(root) <= narrowRootMax
	var b strings.Builder
	i := 0
	for i < len(msg) {
		j := strings.Index(msg[i:], root)
		if j < 0 {
			break
		}
		at := i + j
		end := at + len(root)
		if !boundaryBefore(msg, at) || (narrow && !narrowBoundary(msg, at)) {
			b.WriteString(msg[i : at+1])
			i = at + 1
			continue
		}
		switch {
		case strings.HasPrefix(msg[end:], sep):
			b.WriteString(msg[i:at])
			rest := end + 1
			if rest >= len(msg) || isDelimiter(msg[rest]) {
				// Nothing follows the separator: the root stands alone.
				b.WriteString(filepath.Base(root))
			}
			i = rest
		case bareRootEnd(msg, end):
			b.WriteString(msg[i:at])
			b.WriteString(filepath.Base(root))
			i = end
		default:
			b.WriteString(msg[i:end])
			i = end
		}
	}
	b.WriteString(msg[i:])
	return b.String()
}

// boundaryBefore reports whether a token may start at msg[at]: the start of
// msg, or any previous byte that is not part of a path element. The rule is
// inverted on purpose — an unknown separator (newline from errors.Join, tab,
// quote, bracket, comma) is a boundary, so an unforeseen spelling fails
// closed rather than leaking.
func boundaryBefore(msg string, at int) bool {
	if at == 0 {
		return true
	}
	c := msg[at-1]
	return !isPathChar(c) && c != '.' && c != '/'
}

// narrowRootMax is the longest single-element relative root that gets the
// narrow boundary.
const narrowRootMax = 8

// narrowBoundary is the boundary for a short single-element relative root.
func narrowBoundary(msg string, at int) bool {
	if at == 0 {
		return true
	}
	switch msg[at-1] {
	case ' ', ':', '\n', '\t':
		return true
	}
	return false
}

// isDelimiter reports whether c ends a path token (it cannot begin a name).
func isDelimiter(c byte) bool {
	switch c {
	case ' ', '\n', '\t', '\r', '"', '\'', ')', ',', ';', ':', ']', '>', '`':
		return true
	}
	return false
}

// bareRootEnd reports whether the root ending at msg[end] stands alone as a
// token: the text ends, or the next rune is not part of a path element.
func bareRootEnd(msg string, end int) bool {
	if end >= len(msg) {
		return true
	}
	c := msg[end]
	if isPathChar(c) {
		return false
	}
	if c == '.' && end+1 < len(msg) && isPathChar(msg[end+1]) {
		return false
	}
	return true
}

func isPathChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}
