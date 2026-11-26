// Package skills holds the agent guide for sinetd (the sinetd directory
// beside this file), embedded so the binary can print it with
// sinetd --skill. The file sits here, and not under internal, because
// go:embed reads only the package's own directory and below.
//
// Threats: a file read from the working directory instead of the binary.
// There is one file and no name to choose; every byte comes from the
// embedded copy, and nothing here opens a host path or runs anything.
package skills

import "embed"

//go:embed sinetd/SKILL.md
var files embed.FS

// Path is the guide's path inside the skill directory and the embed.
const Path = "sinetd/SKILL.md"

// Main returns SKILL.md.
func Main() ([]byte, error) {
	return files.ReadFile(Path)
}
