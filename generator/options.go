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
	// SigningKey is the path of the JWK that signs the CoRIM. Unset, the CoRIM
	// is unsigned.
	SigningKey string
	// SigningCert is the path of the X.509 certificate of SigningKey. It is
	// embedded in the signed CoRIM.
	SigningCert string
	// IntermediateCerts is the path of the certificates between SigningCert and
	// a trust anchor. They are embedded after SigningCert.
	IntermediateCerts string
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

	if o.SigningKey != "" && o.Format == FormatJSON {
		return fmt.Errorf("a signed CoRIM cannot be serialized as JSON")
	}

	if o.SigningCert != "" && o.SigningKey == "" {
		return fmt.Errorf("a signing certificate is only meaningful with a signing key")
	}

	if o.IntermediateCerts != "" && o.SigningCert == "" {
		return fmt.Errorf("intermediate certificates are only meaningful with a signing certificate")
	}

	return nil
}
