// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package psa

import (
	"cmp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/gen-corim/scheme/schemetest"
	"github.com/veraison/psatoken"
)

const (
	testToken = "../../data/psa/psa-evidence.cbor"
	testKey   = "../../data/keys/es256-pub.json"
	// a certificate over testKey, issued by ca.pem
	testIAKCert = "../../data/certs/iak.pem"
)

func Test_Generate_golden(t *testing.T) {
	schemetest.Golden(t, New, schemetest.GoldenDir, testToken, "--key="+testKey)
}

func Test_Generate_verification(t *testing.T) {
	for _, tv := range []struct {
		name  string
		token string
		flags []string
		// hasKey is whether an attestation verification key triple is expected
		hasKey bool
		err    string
	}{
		{name: "key", flags: []string{"--key=" + testKey}, hasKey: true},
		{name: "skip-verify without a key", flags: []string{"--skip-verify"}},
		{
			name:  "wrong key",
			flags: []string{"--key=../../data/keys/wrong-es256.json"},
			err:   "error verifying the evidence signature",
		},
		{name: "not a token", token: testKey, flags: []string{"--key=" + testKey}, err: "error decoding token from"},
		{
			name:   "certificate and its anchor",
			flags:  []string{"--key=" + testIAKCert, "--trust-anchors=../../data/certs/ca.pem"},
			hasKey: true,
		},
		{
			name:  "certificate and another anchor",
			flags: []string{"--key=" + testIAKCert, "--trust-anchors=../../data/certs/other-ca.pem"},
			err:   "error verifying the certificate in",
		},
	} {
		t.Run(tv.name, func(t *testing.T) {
			payloads, err := schemetest.Generate(t, New, cmp.Or(tv.token, testToken), tv.flags...)
			if tv.err != "" {
				assert.ErrorContains(t, err, tv.err)
				return
			}

			require.NoError(t, err)

			triples := payloads[0].Comids[0].Triples
			assert.NotNil(t, triples.ReferenceValues)
			assert.Equal(t, tv.hasKey, triples.AttestVerifKeys != nil)
		})
	}
}

// The TF-M tokens spell their measurement description "SHA256", not "sha-256".
func Test_Generate_tfm_vectors(t *testing.T) {
	for _, token := range []string{"psa-iot-1_sign1.bin", "psa-2_0_0_sign1.bin"} {
		t.Run(token, func(t *testing.T) {
			_, err := schemetest.Generate(t, New, "../../data/psa/tfm/"+token, "--key=../../data/psa/tfm/public.pem")
			assert.NoError(t, err)
		})
	}
}

func Test_SwComponentMeasurements_contradictory_description(t *testing.T) {
	value, signerID, desc := make([]byte, 32), make([]byte, 32), "sha-512"
	component := &psatoken.SwComponent{MeasurementValue: &value, SignerID: &signerID, MeasurementDesc: &desc}

	_, err := SwComponentMeasurements([]psatoken.ISwComponent{component}, "psa.software-component", "sha-256")
	assert.ErrorContains(t, err, `software component at index 0: the token names hash algorithm "sha-512"`)
}
