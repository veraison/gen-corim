// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The scheme packages write the goldens through the generator API. The command
// line must reproduce them byte for byte.
func Test_DefaultSchemes_reproduce_the_goldens(t *testing.T) {
	const data = "../data/"

	for name, tv := range map[string]struct {
		args    []string
		goldens []string
	}{
		"psa": {
			args:    []string{data + "psa/psa-evidence.cbor", "--key=" + data + "keys/es256-pub.json"},
			goldens: []string{"psa-endorsements.cbor"},
		},
		"cca": {
			args:    []string{data + "cca/tf-rmm/cca_token.cbor", "--key=" + data + "cca/tf-rmm/cca_platform.pub"},
			goldens: []string{"cca-platform-endorsements.cbor", "cca-realm-endorsements.cbor"},
		},
		"snp": {
			args:    []string{data + "snp/report.bin", "--skip-verify"},
			goldens: []string{"snp-endorsements.cbor"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()

			args := append([]string{name, "--seed=golden", "--output-dir=" + out, "--template-dir=" + data + "templates/" + name},
				tv.args...)

			_, err := run(afero.NewOsFs(), DefaultSchemes, args...)
			require.NoError(t, err)

			for _, golden := range tv.goldens {
				want, err := os.ReadFile(filepath.Join(data, "golden", golden))
				require.NoError(t, err)

				got, err := os.ReadFile(filepath.Join(out, golden))
				require.NoError(t, err)

				assert.Equal(t, want, got, golden)
			}
		})
	}
}

// Flags bound to package-level state would leak from one command to the next.
func Test_DefaultSchemes_factories_return_fresh_flag_state(t *testing.T) {
	for _, newScheme := range DefaultSchemes {
		first := pflag.NewFlagSet("first", pflag.ContinueOnError)
		newScheme().AddFlags(first)

		second := pflag.NewFlagSet("second", pflag.ContinueOnError)
		newScheme().AddFlags(second)

		first.VisitAll(func(f *pflag.Flag) {
			value := "x"
			if f.Value.Type() == "bool" {
				value = "true"
			}

			require.NoError(t, first.Set(f.Name, value), f.Name)
		})

		second.VisitAll(func(f *pflag.Flag) {
			assert.Equal(t, f.DefValue, f.Value.String(), f.Name)
		})
	}
}
