// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package cca

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ccaplatform "github.com/veraison/ccatoken/platform"
	"github.com/veraison/corim/comid"
	"github.com/veraison/gen-corim/scheme/schemetest"
	"github.com/veraison/psatoken"
)

const (
	tfRmmToken = "../../data/cca/tf-rmm/cca_token.cbor"
	tfRmmKey   = "../../data/cca/tf-rmm/cca_platform.pub"
	// a certificate over tfRmmKey, issued by ca.pem
	testCPAKCert = "../../data/certs/cpak.pem"

	// legacyKey signs the legacy and the draft vectors
	legacyToken = "../../data/cca/cca-evidence.cbor"
	legacyKey   = "../../data/keys/es256-pub.json"
)

func Test_Generate_golden(t *testing.T) {
	schemetest.Golden(t, New, schemetest.GoldenDir, tfRmmToken, "--key="+tfRmmKey)
}

func Test_Generate(t *testing.T) {
	for _, tv := range []struct {
		name   string
		token  string
		flags  []string
		labels []string
		err    string
	}{
		{name: "platform", token: tfRmmToken, flags: []string{"--key=" + tfRmmKey, "--part=platform"}, labels: []string{"platform"}},
		{name: "realm", token: tfRmmToken, flags: []string{"--key=" + tfRmmKey, "--part=realm"}, labels: []string{"realm"}},
		{name: "both", token: tfRmmToken, flags: []string{"--key=" + tfRmmKey, "--part=both"}, labels: []string{"platform", "realm"}},
		{
			name:  "unknown part",
			token: tfRmmToken,
			flags: []string{"--key=" + tfRmmKey, "--part=firmware"},
			err:   `unsupported part "firmware"`,
		},
		{
			name:  "a PSA token",
			token: "../../data/psa/psa-evidence.cbor",
			flags: []string{"--key=" + legacyKey},
			err:   "error decoding token from",
		},
		{
			name:  "wrong key",
			token: tfRmmToken,
			flags: []string{"--key=../../data/keys/wrong-es256.json"},
			err:   "error verifying the evidence signature",
		},
		{
			name:   "certificate and its anchor",
			token:  tfRmmToken,
			flags:  []string{"--key=" + testCPAKCert, "--trust-anchors=../../data/certs/ca.pem"},
			labels: []string{"platform", "realm"},
		},
		{
			name:  "certificate and another anchor",
			token: tfRmmToken,
			flags: []string{"--key=" + testCPAKCert, "--trust-anchors=../../data/certs/other-ca.pem"},
			err:   "error verifying the certificate in",
		},
		{
			// its platform hash-alg-id claim agrees with its measurements
			name:   "legacy platform",
			token:  legacyToken,
			flags:  []string{"--key=" + legacyKey, "--part=platform"},
			labels: []string{"platform"},
		},
		{
			// ccatoken accepts the contradiction, which must not be resolved here
			name:  "legacy realm names SHA-256 for 64 byte measurements",
			token: legacyToken,
			flags: []string{"--key=" + legacyKey},
			err:   `cca.rim: the token names hash algorithm "sha-256" for a measurement value of 64 bytes`,
		},
	} {
		t.Run(tv.name, func(t *testing.T) {
			payloads, err := schemetest.Generate(t, New, tv.token, tv.flags...)
			if tv.err != "" {
				assert.ErrorContains(t, err, tv.err)
				return
			}

			require.NoError(t, err)

			labels := make([]string, 0, len(payloads))
			for _, payload := range payloads {
				labels = append(labels, payload.Label)
			}

			assert.Equal(t, tv.labels, labels)
		})
	}
}

func Test_Generate_skip_verify_without_key(t *testing.T) {
	payloads, err := schemetest.Generate(t, New, tfRmmToken, "--skip-verify", "--part=platform")
	require.NoError(t, err)

	assert.Nil(t, payloads[0].Comids[0].Triples.AttestVerifKeys)
}

func Test_Generate_optional_platform_claims(t *testing.T) {
	payloads, err := schemetest.Generate(t, New,
		"../../data/cca/draft-rev03/cca_token_optional.cbor", "--key="+legacyKey, "--part=platform")
	require.NoError(t, err)

	values := payloads[0].Comids[0].Triples.ReferenceValues.Values[0].Measurements.Values
	require.Greater(t, len(values), 3)
	values = values[len(values)-3:]

	keys := make([]string, 0, len(values))
	for i := range values {
		keys = append(keys, values[i].Key.Value.String())
	}

	assert.Equal(t, []string{"cca.platform-manufacturing-config", "cca.rotpk.CM.0", "cca.rotpk.DM.3"}, keys)
	assert.Equal(t, []byte{0x01, 0x02, 0x03}, values[0].Val.RawValue.Bytes())
	assert.Equal(t, bytes.Repeat([]byte{0x07}, 32), (*values[1].Val.CryptoKeys)[0].Value.Bytes())
}

func Test_platformMeasurements_contradictory_hash_alg_id(t *testing.T) {
	claims, err := ccaplatform.NewClaimsWithProfile(ccaplatform.ProfileNameV2)
	require.NoError(t, err)

	value, signerID := make([]byte, 32), make([]byte, 32)
	component := &psatoken.SwComponent{MeasurementValue: &value, SignerID: &signerID}

	require.NoError(t, claims.SetSoftwareComponents([]psatoken.ISwComponent{component}))
	require.NoError(t, claims.SetHashAlgID("sha-512"))

	_, err = platformMeasurements(claims)
	assert.ErrorContains(t, err, `the token names hash algorithm "sha-512" for a measurement value of 32 bytes`)
}

func Test_TBBRoTPK_duplicate_slot(t *testing.T) {
	claims, err := ccaplatform.NewClaimsWithProfile(ccaplatform.ProfileNameV2)
	require.NoError(t, err)

	items := make(ccaplatform.TBBRoTPKItems, 2)

	for i := range items {
		items[i] = &ccaplatform.TBBRoTPKItem{}
		require.NoError(t, items[i].SetName("CM"))
		require.NoError(t, items[i].SetIndex(1))
		require.NoError(t, items[i].SetHash(bytes.Repeat([]byte{byte(i)}, 32)))
	}

	require.NoError(t, claims.SetTBBRoTPK(items))

	err = addTBBRoTPKMeasurements(comid.NewMeasurements(), claims)
	assert.EqualError(t, err, "the token reports more than one TBB RoTPK for cca.rotpk.CM.1")
}
