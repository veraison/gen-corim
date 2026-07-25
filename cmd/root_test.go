// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_SchemeCmd_flags_reach_the_generator(t *testing.T) {
	fs := testFs(t)

	var outputs [2][]byte

	for i, dir := range []string{"first", "second"} {
		out, err := runTest(fs, "--output-dir="+dir, "--format=json", "--seed=x", "--id-prefix=acme-")
		require.NoError(t, err)
		assert.Equal(t, ">> generated \""+dir+"/test-endorsements.json\"\n", out)

		outputs[i], err = afero.ReadFile(fs, dir+"/test-endorsements.json")
		require.NoError(t, err)
	}

	assert.Equal(t, outputs[0], outputs[1])
	assert.Contains(t, string(outputs[0]), `"corim-id":"acme-`)
}

func Test_SchemeCmd_corim_file(t *testing.T) {
	fs := testFs(t)

	out, err := runTest(fs, "--corim-file=out/mine.cbor")
	require.NoError(t, err)
	assert.Equal(t, ">> generated \"out/mine.cbor\"\n", out)

	_, err = runTest(fs, "--corim-file=out/mine.cbor", "--output-dir=out")
	assert.ErrorContains(t, err, "[corim-file output-dir] were all set")
}
