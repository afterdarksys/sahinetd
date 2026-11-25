package config

import (
	"errors"
	"os"
)

// Threats: under the shipped unit the daemon holds CAP_SETUID and
// CAP_SETGID, and a child that ran as the daemon's own uid could read its
// keys, replace its grant socket and signal it (review 1 H1). DropRule
// refuses, before any socket opens, an exec service that would run as the
// daemon's uid or gid (drop_required) or as uid or gid 0 (root_refused).
// lab_exec_as_daemon lifts drop_required for a local file only; it never
// lifts root_refused. setuid_to and setgid_to, when set, mirror the
// supervisor's unit lists so a service id the supervisor's filter would
// refuse fails at load and at lease apply (id_unlisted) instead of at every
// connection. DropRule does not prove the supervisor grants the ids: a list
// that does not match the unit still fails at the drop (drop_denied).

// DropPolicy is what an exec child may run as.
type DropPolicy struct {
	// UID and GID are the daemon's own ids.
	UID, GID int
	// Lab is lab_exec_as_daemon: an exec child may run as the daemon.
	Lab bool
	// UIDs and GIDs, when not nil, are the only ids a child may switch to.
	UIDs, GIDs []int
}

// Policy is the drop policy for a daemon running as uid and gid.
func (f *File) Policy(uid, gid int) DropPolicy {
	if f == nil {
		return DropPolicy{UID: uid, GID: gid}
	}
	return DropPolicy{UID: uid, GID: gid, Lab: f.LabExecAsDaemon, UIDs: f.SetuidTo, GIDs: f.SetgidTo}
}

// ProcessPolicy is Policy for this process's euid and egid.
func (f *File) ProcessPolicy() DropPolicy {
	return f.Policy(os.Geteuid(), os.Getegid())
}

// DropRule checks the identity one service's children would run as. A
// proxy service has no child, so only root_refused applies to it.
func DropRule(svc Service, p DropPolicy) error {
	if svc.UID == 0 || svc.GID == 0 {
		return errors.New("root_refused")
	}
	if svc.Backend != "exec" {
		return nil
	}
	if svc.UID < 0 || svc.GID < 0 || svc.UID == p.UID || svc.GID == p.GID {
		if !p.Lab {
			return errors.New("drop_required")
		}
		// In the lab a child without a user is the daemon: never root.
		if p.UID == 0 || p.GID == 0 {
			return errors.New("root_refused")
		}
		return nil
	}
	if p.UIDs != nil && !hasID(p.UIDs, svc.UID) || p.GIDs != nil && !hasID(p.GIDs, svc.GID) {
		return errors.New("id_unlisted")
	}
	return nil
}

func hasID(ids []int, id int) bool {
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

// parseIDs checks a setuid_to or setgid_to list: 1 to 64 unique ids, none
// 0 or the all-ones sentinel, as the supervisor's unit rules require.
func parseIDs(in []int64) ([]int, error) {
	if in == nil {
		return nil, nil
	}
	if len(in) == 0 || len(in) > 64 {
		return nil, errors.New("bad_ids")
	}
	out := make([]int, 0, len(in))
	for _, v := range in {
		if v <= 0 || v >= 1<<32-1 || hasID(out, int(v)) {
			return nil, errors.New("bad_ids")
		}
		out = append(out, int(v))
	}
	return out, nil
}
