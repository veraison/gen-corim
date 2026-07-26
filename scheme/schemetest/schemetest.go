// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package schemetest drives a scheme through the generator as the command line
// does. It must run from a package under schemes/ and reads the templates from
// data/templates/<sub-command>.
package schemetest

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/corim"
	"github.com/veraison/gen-corim/generator"
	"github.com/veraison/gen-corim/scheme"
)

const dataDir = "../../data"

// GoldenDir holds the golden CoRIMs.
const GoldenDir = dataDir + "/golden"

var update = flag.Bool("update", false, "regenerate the golden CoRIMs")

// Generate runs a new scheme over the evidence file with the given command line
// flags.
func Generate(t *testing.T, newScheme scheme.Factory, evidenceFile string, flags ...string) ([]scheme.Payload, error) {
	t.Helper()

	_, payloads, err := run(t, newScheme, &generator.Options{}, evidenceFile, flags)

	return payloads, err
}

// Golden runs a new scheme with a fixed seed. For every CoRIM written it checks
// that:
//   - it equals the file of the same name in goldenDir, byte for byte
//   - that file passes the decoding and validation of the corim library
//
// With -update it rewrites the files in goldenDir instead.
func Golden(t *testing.T, newScheme scheme.Factory, goldenDir, evidenceFile string, flags ...string) {
	t.Helper()

	opts := &generator.Options{OutputDir: t.TempDir(), Seed: "golden"}

	g, payloads, err := run(t, newScheme, opts, evidenceFile, flags)
	require.NoError(t, err)

	paths, err := g.Write(payloads)
	require.NoError(t, err)

	for _, path := range paths {
		got, err := os.ReadFile(path)
		require.NoError(t, err)

		golden := filepath.Join(goldenDir, filepath.Base(path))

		if *update {
			require.NoError(t, os.MkdirAll(goldenDir, 0o750))
			require.NoError(t, os.WriteFile(golden, got, 0o600)) //nolint:gosec // the path is the test's own

			continue
		}

		want, err := os.ReadFile(golden)
		require.NoError(t, err, "golden file missing; regenerate with -update")
		assert.Equal(t, want, got, golden)

		_, err = corim.UnmarshalAndValidateUnsignedCorimFromCBOR(want)
		assert.NoError(t, err, golden)
	}
}

func run(
	t *testing.T, newScheme scheme.Factory, opts *generator.Options, evidenceFile string, flags []string,
) (*generator.Generator, []scheme.Payload, error) {
	t.Helper()

	fs := afero.NewOsFs()
	s := newScheme()
	name, _, _ := strings.Cut(s.Use(), " ")

	flagSet := pflag.NewFlagSet(name, pflag.ContinueOnError)
	s.AddFlags(flagSet)
	require.NoError(t, flagSet.Parse(flags))

	opts.TemplateDir = filepath.Join(dataDir, "templates", name)
	opts.Format = generator.FormatCBOR

	g, err := generator.New(fs, opts, name)
	require.NoError(t, err)

	payloads, err := s.Generate(fs, g, evidenceFile)

	return g, payloads, err
}
