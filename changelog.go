// Package patchsight holds the files that belong to the repository root and
// go into the binary. go:embed cannot read a parent directory, so the one
// package that sits next to CHANGELOG.md embeds it. There is no copy of the file
// that could differ from the real one.
package patchsight

import _ "embed"

// Changelog is the text of CHANGELOG.md of this build.
//
//go:embed CHANGELOG.md
var Changelog string
