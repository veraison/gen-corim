// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package snp generates AMD SEV-SNP reference values
// (draft-deeglaze-amd-sev-snp-corim-profile-02) from an attestation report.
package snp

import (
	"errors"
	"fmt"

	"github.com/spf13/afero"
	"github.com/spf13/pflag"
	"github.com/veraison/corim/comid"
	"github.com/veraison/gen-corim/scheme"
)

// ProfileURI is the profile of draft-deeglaze-amd-sev-snp-corim-profile. The tag
// is that of the editor's copy. The published draft-02 still says 2024.
//
//	https://github.com/deeglaze/draft-deeglaze-amd-sev-snp-corim-profile
const ProfileURI = "tag:amd.com,2025:snp-corim-profile"

// Scheme generates reference values from a SEV-SNP attestation report.
type Scheme struct {
	scheme.VerifyOptions
	cspID string
}

// New returns a SEV-SNP scheme with its own flag state.
func New() scheme.Scheme {
	return &Scheme{
		VerifyOptions: scheme.NewVerifyOptions(scheme.VerifyConfig{
			KeyUsage:          "VCEK or VLEK certificate, in PEM or DER format, used to verify the report",
			HasBuiltinAnchors: true,
		}),
	}
}

func (o *Scheme) Use() string { return "snp <report-file>" }

func (o *Scheme) Short() string {
	return "generate SEV-SNP reference values from an attestation report"
}

func (o *Scheme) Long() string {
	return `Generate AMD SEV-SNP reference values from an attestation report.

The launch measurement is taken from the report as it stands, so the reference
values describe the machine that produced it.

	gen-corim snp report.bin --key=vcek.pem --template-dir=templates

The report signature is checked against the VCEK or VLEK certificate given with
--key, unless --skip-verify is used. An extended report carries its own
certificate table, and where it does the certificate is taken from there and
--key may be left out.

That certificate is itself verified against AMD's trust anchors, which
gen-corim carries for Milan, Genoa and Turin, so a certificate that is not a
KDS-issued endorsement key of a currently valid chain is rejected. Newer
product lines need their chain supplying with --trust-anchors, in the format
the AMD key distribution service publishes it:

	gen-corim snp report.bin --key=vcek.pem --trust-anchors=cert_chain.pem \
		--template-dir=templates

Revocation is not checked unless --crl names a list, which has to be signed by
the AMD root key of the product line.

gen-corim makes no network calls, so none of these is ever fetched for you.
snpguest retrieves all three for a given report, taking the chip ID and TCB
version to ask for from the report itself:

	snpguest fetch vcek pem ./certs report.bin
	snpguest fetch ca   pem ./certs -r report.bin
	snpguest fetch crl  pem ./certs -r report.bin
`
}

func (o *Scheme) AddFlags(flags *pflag.FlagSet) {
	o.VerifyOptions.AddFlags(flags)
	flags.StringVar(&o.cspID, "csp-id", "",
		"identifier of the cloud service provider, for reports signed by a CSP")
}

// Generate decodes the report, verifies it and returns one CoMID.
func (o *Scheme) Generate(fs afero.Fs, b scheme.ComidBuilder, reportFile string) ([]scheme.Payload, error) {
	v, err := o.Resolve(fs)
	if err != nil {
		return nil, err
	}

	raw, err := afero.ReadFile(fs, reportFile)
	if err != nil {
		return nil, fmt.Errorf("error loading report from %s: %w", reportFile, err)
	}

	report, chain, err := decodeReport(raw)
	if err != nil {
		return nil, fmt.Errorf("error decoding report from %s: %w", reportFile, err)
	}

	if v.Mode != scheme.ModeSkip {
		if err = verifyReport(v, report, chain); err != nil {
			return nil, fmt.Errorf("error verifying report from %s: %w", reportFile, err)
		}
	}

	env, err := environment(report, o.cspID)
	if err != nil {
		return nil, err
	}

	m, err := b.NewComid(ProfileURI)
	if err != nil {
		return nil, err
	}

	if m.AddReferenceValue(&comid.ValueTriple{
		Environment:  *env,
		Measurements: *measurements(report, report.GetMeasurement()),
	}) == nil {
		return nil, errors.New("error adding the reference value")
	}

	if err := m.Valid(); err != nil {
		return nil, fmt.Errorf("error validating the generated CoMID: %w", err)
	}

	return []scheme.Payload{{Profile: ProfileURI, Comids: []*comid.Comid{m}}}, nil
}
