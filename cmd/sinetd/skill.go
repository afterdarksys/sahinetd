package main

// sinetd --skill prints the agent guide embedded in the binary (package
// skills), so a person can install it with
// sinetd --skill > ~/.claude/skills/sinetd/SKILL.md.
//
// Threats: a print command that turns into something else. --skill owns
// the whole command line: any other flag, command or argument is a usage
// error before anything is read, so it loads no config, signals nothing
// and reads nothing from disk or the working directory; every byte is the
// embedded copy. It writes only to stdout.

import (
	"fmt"

	"github.com/afterdarksys/sinetd/skills"
)

// skillMode is true when --skill is any argument: runSkill then owns the
// command line and refuses everything else.
func skillMode(args []string) bool {
	for _, a := range args {
		if a == "--skill" {
			return true
		}
	}
	return false
}

// runSkill prints SKILL.md for exactly `sinetd --skill`.
func runSkill(args []string) int {
	if len(args) != 1 {
		usage()
		return 2
	}
	b, err := skills.Main()
	if err != nil {
		fmt.Fprintln(stderr, "skill: embedded file unreadable")
		return 1
	}
	if _, err := stdout.Write(b); err != nil {
		fmt.Fprintln(stderr, "skill: write failed")
		return 1
	}
	return 0
}
