package serve

import (
	"errors"
	"net/http"

	"github.com/agenthof/agenthof/internal/identity"
)

// errPointNotConfigured: no point verifier or audience is configured, so
// the admission leg is unavailable. errNoPointToken: the request carried no
// usable point token. Fixed text — never echoes token claims.
var (
	errPointNotConfigured = errors.New("admission is not available: no point audience configured")
	errNoPointToken       = errors.New("no point authorization")
)

// authPoint verifies the execution point's own token (a machine identity,
// no email) carried in X-Agenthof-Point-Authorization. Like the invoker
// bearer, the token is never logged or ledgered here: the caller logs the
// returned error. It does no enrollment lookup.
func (s *Server) authPoint(r *http.Request) (identity.Workload, error) {
	if s.cfg.PointAuth == nil || s.cfg.PointAudience == "" {
		return identity.Workload{}, errPointNotConfigured
	}
	raw, ok := bearer(r.Header.Get("X-Agenthof-Point-Authorization"))
	if !ok {
		return identity.Workload{}, errNoPointToken
	}
	return s.cfg.PointAuth.VerifyWorkload(r.Context(), raw, s.cfg.PointAudience)
}
