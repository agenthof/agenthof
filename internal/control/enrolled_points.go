package control

import "github.com/agenthof/agenthof/internal/ledger"

// EnrolledPoints folds the control ledger into the set of execution points
// currently enrolled. Walking the decodable records in order, a successful
// point-enroll adds the point or replaces the entry of the same name with its
// payload, and a successful point-revoke removes the entry it names (a revoke
// of a point never enrolled changes nothing). A record that did not succeed,
// or that Decode rejects, is skipped, as LastInstalling skips it. The result
// is in enroll order: a replaced point keeps its place, and a point enrolled
// again after a revoke goes to the end.
func EnrolledPoints(records []ledger.Record) []EnrollPoint {
	var set []EnrollPoint
	for _, r := range records {
		d, err := Decode(r.Raw)
		if err != nil || d.Outcome != "success" || d.Point == nil {
			continue
		}
		switch d.Action {
		case "point-enroll":
			if i := indexPoint(set, d.Point.Name); i >= 0 {
				set[i] = *d.Point
			} else {
				set = append(set, *d.Point)
			}
		case "point-revoke":
			if i := indexPoint(set, d.Point.Name); i >= 0 {
				set = append(set[:i], set[i+1:]...)
			}
		}
	}
	return set
}

// LookupPointByClient returns the currently enrolled point whose client
// identity is (issuer, subject), or false when none is. Enrollment keeps one
// point per client identity; were several to match, the earliest enrolled is
// returned.
func LookupPointByClient(records []ledger.Record, issuer, subject string) (EnrollPoint, bool) {
	for _, p := range EnrolledPoints(records) {
		if p.Issuer == issuer && p.Subject == subject {
			return p, true
		}
	}
	return EnrollPoint{}, false
}

// LookupPointByClientAnyStatus returns the point whose client identity is
// (issuer, subject) whether it is currently enrolled or has since been revoked,
// and reports which. The folding matches EnrolledPoints, except that a revoked
// point is kept with its flag set, and a later enroll of the same name clears
// it. pt is the enrollment payload as of the last enroll. ok is false only when
// no successful enroll ever named this client; were several points to match,
// the earliest enrolled is returned.
func LookupPointByClientAnyStatus(records []ledger.Record, issuer, subject string) (pt EnrollPoint, revoked, ok bool) {
	type entry struct {
		point   EnrollPoint
		revoked bool
	}
	var set []entry
	index := func(name string) int {
		for i, e := range set {
			if e.point.Name == name {
				return i
			}
		}
		return -1
	}
	for _, r := range records {
		d, err := Decode(r.Raw)
		if err != nil || d.Outcome != "success" || d.Point == nil {
			continue
		}
		switch d.Action {
		case "point-enroll":
			if i := index(d.Point.Name); i >= 0 {
				set[i] = entry{point: *d.Point}
			} else {
				set = append(set, entry{point: *d.Point})
			}
		case "point-revoke":
			if i := index(d.Point.Name); i >= 0 {
				set[i].revoked = true
			}
		}
	}
	for _, e := range set {
		if e.point.Issuer == issuer && e.point.Subject == subject {
			return e.point, e.revoked, true
		}
	}
	return EnrollPoint{}, false, false
}

// PointRef names one enrolled point entry and whether it is revoked.
type PointRef struct {
	Name    string
	Revoked bool
}

// PointsForClient returns every point entry whose CURRENT fold entry is bound
// to the client (issuer, subject), currently enrolled ones first and revoked
// ones after, each group in enrollment order. A name later enrolled for a
// different client holds that client's entry, so it is not in this client's
// set. A client that was never enrolled yields nothing.
func PointsForClient(records []ledger.Record, issuer, subject string) []PointRef {
	type entry struct {
		point   EnrollPoint
		revoked bool
	}
	var set []entry
	index := func(name string) int {
		for i, e := range set {
			if e.point.Name == name {
				return i
			}
		}
		return -1
	}
	for _, r := range records {
		d, err := Decode(r.Raw)
		if err != nil || d.Outcome != "success" || d.Point == nil {
			continue
		}
		switch d.Action {
		case "point-enroll":
			if i := index(d.Point.Name); i >= 0 {
				set[i] = entry{point: *d.Point}
			} else {
				set = append(set, entry{point: *d.Point})
			}
		case "point-revoke":
			if i := index(d.Point.Name); i >= 0 {
				set[i].revoked = true
			}
		}
	}
	var live, revoked []PointRef
	for _, e := range set {
		if e.point.Issuer != issuer || e.point.Subject != subject {
			continue
		}
		if e.revoked {
			revoked = append(revoked, PointRef{Name: e.point.Name, Revoked: true})
		} else {
			live = append(live, PointRef{Name: e.point.Name})
		}
	}
	return append(live, revoked...)
}

// IsEnrolledPointClient reports whether (issuer, subject) is the client
// identity of any currently enrolled point. A revoked point is not enrolled.
func IsEnrolledPointClient(records []ledger.Record, issuer, subject string) bool {
	_, ok := LookupPointByClient(records, issuer, subject)
	return ok
}

func indexPoint(set []EnrollPoint, name string) int {
	for i, p := range set {
		if p.Name == name {
			return i
		}
	}
	return -1
}
