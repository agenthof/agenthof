package main

import (
	"sort"

	"github.com/agenthof/agenthof/internal/completeness"
)

// treeRunIDs returns rootID followed by every run under logDir whose parent
// chain reaches it, so a recovery pass can report a whole run tree after the
// process that ran it is gone. Ids come from ledger filenames and parent
// fields, so only host-minted shapes (localRunID) are returned; anything
// else is skipped rather than turned into a path. Descendants are ordered
// by id, and each id is visited once, so a corrupt parent cycle terminates.
func treeRunIDs(logDir, rootID string) ([]string, error) {
	parents, err := completeness.Parents(logDir)
	if err != nil {
		return nil, err
	}
	children := map[string][]string{}
	for child, parent := range parents {
		if localRunID.MatchString(child) && localRunID.MatchString(parent) {
			children[parent] = append(children[parent], child)
		}
	}
	for _, c := range children {
		sort.Strings(c)
	}
	if !localRunID.MatchString(rootID) {
		return nil, nil
	}
	seen := map[string]bool{rootID: true}
	out := []string{rootID}
	for i := 0; i < len(out); i++ {
		for _, c := range children[out[i]] {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out, nil
}
