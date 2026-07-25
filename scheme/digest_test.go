// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package scheme

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/veraison/corim/comid"
)

func Test_DigestAlgorithm(t *testing.T) {
	for _, tv := range []struct {
		algName  string
		valueLen int
		expected int
		err      string
	}{
		{"", 32, comid.Sha256, ""},
		{"", 48, comid.Sha384, ""},
		{"", 64, comid.Sha512, ""},
		{"sha-384", 48, comid.Sha384, ""},
		{"SHA256", 32, comid.Sha256, ""},
		{" sha_512 ", 64, comid.Sha512, ""},
		{"sha3-256", 32, comid.Sha3_256, ""},
		{"SHA256", 64, 0, `the token names hash algorithm "SHA256" for a measurement value of 64 bytes`},
		{"not-a-hash", 32, 0, `unknown hash algorithm "not-a-hash"`},
		{"sha-256", 20, 0, "cannot determine the hash algorithm of a 20 byte measurement value"},
	} {
		algID, err := DigestAlgorithm(make([]byte, tv.valueLen), tv.algName)

		if tv.err != "" {
			assert.ErrorContains(t, err, tv.err, "%q, %d bytes", tv.algName, tv.valueLen)
			continue
		}

		assert.NoError(t, err, "%q, %d bytes", tv.algName, tv.valueLen)
		assert.Equal(t, tv.expected, algID, "%q, %d bytes", tv.algName, tv.valueLen)
	}
}
