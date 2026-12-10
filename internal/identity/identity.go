package identity

import "os"

type Invoker struct {
	// Subject is the authorization anchor: for OIDC the immutable, issuer-
	// scoped `sub` claim; for --as the asserted name.
	Subject string `json:"subject"`
	// Email is the verified email of an OIDC invoker, recorded for display
	// only — never an authorization key. Empty for an asserted invoker.
	Email  string   `json:"email,omitempty"`
	Issuer string   `json:"issuer"`
	Method string   `json:"method"`
	Groups []string `json:"groups,omitempty"`
}

// Display is the human-readable identity: the verified email when there is
// one, else the subject. For rendering and filtering only, never for
// authorization.
func (inv Invoker) Display() string {
	if inv.Email != "" {
		return inv.Email
	}
	return inv.Subject
}

func Static(as string) Invoker {
	subject := as
	if subject == "" {
		subject = os.Getenv("USER")
	}
	if subject == "" {
		subject = "unknown"
	}
	return Invoker{Subject: subject, Issuer: "local", Method: "asserted"}
}
