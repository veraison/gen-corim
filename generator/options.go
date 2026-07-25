// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package generator

import "fmt"

// Output formats accepted by the --format flag.
const (
	FormatCBOR = "cbor"
	FormatJSON = "json"
)

// Options are the settings common to every scheme.
type Options struct {
	// TemplateDir is the directory holding the templates.
	TemplateDir string
	// OutputDir is the directory the generated CoRIMs are written to.
	OutputDir string
	// CorimFile is the whole path of the generated CoRIM and replaces OutputDir.
	// It is only valid for a run that produces one CoRIM.
	CorimFile string
	// Format is either FormatCBOR or FormatJSON.
	Format string
	// Seed makes the generated ids reproducible. Unset, they are random.
	Seed string
	// IDPrefix turns each generated id into the string of the prefix followed by
	// the UUID.
	IDPrefix string
}

// Valid returns an error if the supplied options are inconsistent.
func (o *Options) Valid() error {
	if o.TemplateDir == "" {
		return fmt.Errorf("template directory not specified")
	}

	if o.Format != FormatCBOR && o.Format != FormatJSON {
		return fmt.Errorf("unsupported format %q, want %q or %q",
			o.Format, FormatCBOR, FormatJSON)
	}

	return nil
}
