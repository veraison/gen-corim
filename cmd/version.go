// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package cmd

import "runtime/debug"

// Version overrides the derived version when set at link time:
//
//	go build -ldflags "-X github.com/veraison/gen-corim/cmd.Version=1.2.3"
var Version string

const unknownVersion = "v0.0.0-unknown"

func version() string {
	bi, _ := debug.ReadBuildInfo()

	return versionFrom(Version, bi)
}

// versionFrom returns the first of:
//   - override
//   - the module version the Go toolchain recorded. That is the tag for a build
//     from a tagged commit or with "go install ...@<tag>", and otherwise a
//     pseudo-version, with "+dirty" for a modified tree
//   - "v0.0.0-rev.<commit>", with "+dirty" for a modified tree, if only the vcs
//     revision is known
//   - "v0.0.0-unknown", e.g. outside a git checkout or under "go test"
//
// The fallbacks are semver prereleases of v0.0.0, so they sort below any release.
func versionFrom(override string, bi *debug.BuildInfo) string {
	if override != "" {
		return override
	}

	if bi == nil {
		return unknownVersion
	}

	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}

	var (
		rev      string
		modified bool
	)

	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}

	if rev == "" {
		return unknownVersion
	}

	if len(rev) > 12 {
		rev = rev[:12]
	}

	// "rev." keeps the prerelease identifier valid semver when the abbreviated
	// hash is all digits with a leading zero
	v := "v0.0.0-rev." + rev

	if modified {
		v += "+dirty"
	}

	return v
}
