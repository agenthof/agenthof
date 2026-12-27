// Package clientenv holds the small client-side helpers shared by the
// agenthof CLI and the terminal viewer: resolving the server base and bearer
// from flags or the environment, warning about a cleartext bearer, and
// sanitizing untrusted text for a terminal. It depends on the standard
// library only.
package clientenv

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// loopbackHost reports whether host (no port) is loopback.
func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// WarnInsecureServer warns when the bearer would travel in cleartext — a
// plain http:// base to a non-loopback host. The token is sent as a Bearer
// header, so that is a credential-in-the-clear risk; loopback and https are
// fine. It covers --server and --control-plane alike.
func WarnInsecureServer(base string, w io.Writer) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" {
		return
	}
	if host := u.Hostname(); host != "" && !loopbackHost(host) {
		_, _ = fmt.Fprintln(w, "warning: --server/--control-plane uses plain HTTP to a non-loopback host; your token is sent in cleartext — use https")
	}
}

// ServerBase resolves --server: the flag, else AGENTHOF_SERVER, else ""
// (the local path).
func ServerBase(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("AGENTHOF_SERVER")
}

// ServerToken resolves the bearer for --server: --token, else
// AGENTHOF_TOKEN. The server verifies it; nothing is verified here.
func ServerToken(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("AGENTHOF_TOKEN")
}

// SanitizeForTerminal drops control characters other than newline and tab
// from an untrusted string bound for a terminal, so a contained leaf's answer
// cannot drive the cursor, recolour, or clear the screen to forge the trust
// signals around it. It is origin.Clean's rule relaxed to keep the line
// structure of a real answer (newlines and tabs) and with no length cap. It
// keeps every graphic rune — IsGraphic, not IsPrint, so non-ASCII spaces like
// NBSP and the ideographic space survive and French/CJK text is not mangled. A
// plain-text look-alike is not prevented by this — only escape sequences are.
func SanitizeForTerminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if r == '\n' || r == '\t' || unicode.IsGraphic(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
