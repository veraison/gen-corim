// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package generator

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/gen-corim/scheme"
)

// testProfile has no extensions registered with the corim library, so the
// tests exercise base CoRIM validation only.
const testProfile = "http://example.com/test-profile"

const (
	testCorimTemplate = `{"entities": [{"name": "ACME Ltd.", "regid": "acme.example", "roles": ["manifestCreator"]}]}`
	testComidTemplate = `{"lang": "en-GB", "tag-identity": {"version": 1}}`
)

func testFs(t *testing.T) afero.Fs {
	t.Helper()

	fs := afero.NewMemMapFs()

	require.NoError(t, afero.WriteFile(fs, "templates/"+CorimTemplateName, []byte(testCorimTemplate), 0644))
	require.NoError(t, afero.WriteFile(fs, "templates/"+ComidTemplateName, []byte(testComidTemplate), 0644))

	return fs
}

func testOptions() *Options {
	return &Options{TemplateDir: "templates", OutputDir: "out", Format: FormatCBOR}
}

// newTestPayload mints a CoMID carrying a minimal reference value from g and
// wraps it in a payload.
func newTestPayload(t *testing.T, g *Generator, label string) scheme.Payload {
	t.Helper()

	m, err := g.NewComid(testProfile)
	require.NoError(t, err)

	meas, err := comid.NewUintMeasurement(uint(0))
	require.NoError(t, err)
	meas.AddDigest(comid.Sha256, make([]byte, 32))

	classID, err := comid.ParseUUID("31fb5abf-023e-4992-aa4e-95f9c1503bfa")
	require.NoError(t, err)

	m.AddReferenceValue(&comid.ValueTriple{
		Environment:  comid.Environment{Class: comid.NewClassUUID(classID)},
		Measurements: *comid.NewMeasurements().Add(meas),
	})

	return scheme.Payload{Profile: testProfile, Label: label, Comids: []*comid.Comid{m}}
}

// writeTestRun writes one CoRIM per label, the first holding two CoMIDs, so
// that a run with two labels draws ids for several CoMIDs and several CoRIMs.
func writeTestRun(t *testing.T, fs afero.Fs, opts *Options, labels ...string) ([]string, error) {
	t.Helper()

	g, err := New(fs, opts, "test")
	require.NoError(t, err)

	payloads := make([]scheme.Payload, 0, len(labels))
	for _, label := range labels {
		payloads = append(payloads, newTestPayload(t, g, label))
	}

	payloads[0].Comids = append(payloads[0].Comids, newTestPayload(t, g, "").Comids...)

	return g.Write(payloads)
}

// writtenIDs decodes the CoRIMs at paths, which validates them independently
// of the code that wrote them, and returns their ids and those of their CoMIDs.
func writtenIDs(t *testing.T, fs afero.Fs, paths []string) []string {
	t.Helper()

	var ids []string

	for _, path := range paths {
		data, err := afero.ReadFile(fs, path)
		require.NoError(t, err)

		uc, err := corim.UnmarshalAndValidateUnsignedCorimFromCBOR(data)
		require.NoError(t, err)

		ids = append(ids, uc.GetID())

		for _, tag := range uc.Tags {
			var m comid.Comid
			require.NoError(t, m.FromCBOR(tag.Content))

			ids = append(ids, m.TagIdentity.TagID.String())
		}
	}

	return ids
}
