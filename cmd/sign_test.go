// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Each error is one only the generator reports, and only for the flag given.
func Test_SchemeCmd_signing_flags_reach_the_generator(t *testing.T) {
	for _, tv := range []struct {
		args     []string
		expected string
	}{
		{[]string{"--signing-key=key.json"}, "error loading template templates/meta-template.json"},
		{[]string{"--signing-cert=cert.pem"}, "a signing certificate is only meaningful with a signing key"},
		{
			[]string{"--signing-key=key.json", "--intermediate-certs=chain.pem"},
			"intermediate certificates are only meaningful with a signing certificate",
		},
	} {
		_, err := runTest(testFs(t), tv.args...)
		assert.ErrorContains(t, err, tv.expected)
	}
}
