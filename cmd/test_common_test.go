// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"testing"

	"github.com/spf13/afero"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/gen-corim/generator"
	"github.com/veraison/gen-corim/scheme"
)

// testScheme keeps the command tests independent of any evidence format. Its
// profile has no extensions registered with the corim library.
type testScheme struct{}

func newTestScheme() scheme.Scheme { return testScheme{} }

func (testScheme) Use() string             { return "test <evidence-file>" }
func (testScheme) Short() string           { return "generate a test CoRIM" }
func (testScheme) Long() string            { return "generate a test CoRIM from test evidence" }
func (testScheme) AddFlags(*pflag.FlagSet) {}

func (testScheme) Generate(fs afero.Fs, b scheme.ComidBuilder, evidenceFile string) ([]scheme.Payload, error) {
	const profile = "http://example.com/test-profile"

	if _, err := afero.ReadFile(fs, evidenceFile); err != nil {
		return nil, err
	}

	m, err := b.NewComid(profile)
	if err != nil {
		return nil, err
	}

	meas, err := comid.NewUintMeasurement(uint(0))
	if err != nil {
		return nil, err
	}

	meas.AddDigest(comid.Sha256, make([]byte, 32))

	classID, err := comid.ParseUUID("31fb5abf-023e-4992-aa4e-95f9c1503bfa")
	if err != nil {
		return nil, err
	}

	m.AddReferenceValue(&comid.ValueTriple{
		Environment:  comid.Environment{Class: comid.NewClassUUID(classID)},
		Measurements: *comid.NewMeasurements().Add(meas),
	})

	return []scheme.Payload{{Profile: profile, Comids: []*comid.Comid{m}}}, nil
}

// testFs returns an in-memory filesystem holding a template directory and a
// stand-in evidence file.
func testFs(t *testing.T) afero.Fs {
	t.Helper()

	fs := afero.NewMemMapFs()

	for path, content := range map[string]string{
		"templates/" + generator.CorimTemplateName: `{}`,
		"templates/" + generator.ComidTemplateName: `{}`,
		"evidence.cbor": "evidence",
	} {
		require.NoError(t, afero.WriteFile(fs, path, []byte(content), 0644))
	}

	return fs
}

// run executes the root command, returning what it wrote to stdout.
func run(fs afero.Fs, factories []scheme.Factory, args ...string) (string, error) {
	var out bytes.Buffer

	cmd := NewRootCmd(fs, factories...)
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)

	err := cmd.Execute()

	return out.String(), err
}

// runTest runs the test scheme over the evidence and templates of testFs.
func runTest(fs afero.Fs, args ...string) (string, error) {
	return run(fs, []scheme.Factory{newTestScheme},
		append([]string{"test", "evidence.cbor", "--template-dir=templates"}, args...)...)
}
