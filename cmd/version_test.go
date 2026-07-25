// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_versionFrom(t *testing.T) {
	const rev = "499dc19e9dc1fb68e1e38ecf8ca8a30bc0fc0353"

	info := func(mainVersion string, settings ...debug.BuildSetting) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: mainVersion}, Settings: settings}
	}

	for _, tv := range []struct {
		name     string
		override string
		bi       *debug.BuildInfo
		want     string
	}{
		{"override", "9.9.9", info("v0.2.0"), "9.9.9"},
		{"no build info", "", nil, "v0.0.0-unknown"},
		{"tag", "", info("v0.2.0"), "v0.2.0"},
		{"devel without vcs", "", info("(devel)"), "v0.0.0-unknown"},
		{
			"devel with revision", "",
			info("(devel)", debug.BuildSetting{Key: "vcs.revision", Value: rev}),
			"v0.0.0-rev.499dc19e9dc1",
		},
		{
			"modified revision", "",
			info("", debug.BuildSetting{Key: "vcs.revision", Value: rev}, debug.BuildSetting{Key: "vcs.modified", Value: "true"}),
			"v0.0.0-rev.499dc19e9dc1+dirty",
		},
		{"short revision", "", info("", debug.BuildSetting{Key: "vcs.revision", Value: "abc"}), "v0.0.0-rev.abc"},
	} {
		assert.Equal(t, tv.want, versionFrom(tv.override, tv.bi), tv.name)
	}
}
