// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package cca generates CCA endorsements (draft-ydb-rats-cca-endorsements-04)
// from a CCA attestation token (draft-ffm-rats-cca-token-05).
package cca

import (
	"fmt"
	"slices"

	"github.com/spf13/afero"
	"github.com/spf13/pflag"
	"github.com/veraison/ccatoken"
	"github.com/veraison/gen-corim/scheme"
)

// Values of --part. The platform and the realm have separate CoRIM profiles, so
// each becomes a CoRIM of its own.
const (
	partPlatform = "platform"
	partRealm    = "realm"
	partBoth     = "both"
)

// Scheme generates the platform and the realm CoRIM of a CCA token.
type Scheme struct {
	scheme.VerifyOptions
	part string
}

// New returns a CCA scheme with its own flag state.
func New() scheme.Scheme {
	return &Scheme{
		VerifyOptions: scheme.NewVerifyOptions(scheme.VerifyConfig{
			KeyUsage: "CPAK public key or certificate, in JWK, PEM or DER format, used to verify the token",
		}),
	}
}

func (o *Scheme) Use() string { return "cca <token-file>" }

func (o *Scheme) Short() string { return "generate CCA endorsements from a CCA token" }

func (o *Scheme) Long() string {
	return `Generate CCA endorsements from a CCA attestation token.

A CCA token describes two target environments, the platform and the realm, and
each has its own CoRIM profile. They are therefore emitted as two CoRIMs; use
--part to generate only one of them.

	gen-corim cca token.cbor --key=cpak-pub.pem --template-dir=templates
	gen-corim cca token.cbor --key=cpak-pub.pem --template-dir=templates --part=platform

The software components of the platform token become the reference values of
the platform CoRIM, along with its configuration, and the key supplied with
--key becomes its attestation verification key. The token signature is checked
against that key first, unless --skip-verify is given.

--key may name a CPAK certificate rather than a bare key. Given
--trust-anchors, the certificate is verified to those anchors before its key is
trusted, and --crl checks the chain against a revocation list. Without
--trust-anchors the certificate is only a container for the key, and nothing
vouches for it.

	gen-corim cca token.cbor --key=cpak.pem --trust-anchors=ca.pem \
		--template-dir=templates
`
}

func (o *Scheme) AddFlags(flags *pflag.FlagSet) {
	o.VerifyOptions.AddFlags(flags)
	flags.StringVar(&o.part, "part", partBoth,
		"which part of the token to generate endorsements for: platform, realm or both")
}

// Generate decodes the token, verifies its signature and returns one payload per
// requested part.
func (o *Scheme) Generate(fs afero.Fs, b scheme.ComidBuilder, tokenFile string) ([]scheme.Payload, error) {
	if !slices.Contains([]string{partPlatform, partRealm, partBoth}, o.part) {
		return nil, fmt.Errorf("unsupported part %q, want %q, %q or %q",
			o.part, partPlatform, partRealm, partBoth)
	}

	token, err := afero.ReadFile(fs, tokenFile)
	if err != nil {
		return nil, fmt.Errorf("error loading token from %s: %w", tokenFile, err)
	}

	evidence, err := ccatoken.DecodeAndValidateEvidenceFromCBOR(token)
	if err != nil {
		return nil, fmt.Errorf("error decoding token from %s: %w", tokenFile, err)
	}

	verifKey, err := o.VerifyEvidence(fs, evidence.Verify)
	if err != nil {
		return nil, err
	}

	var payloads []scheme.Payload

	if o.part != partRealm {
		payload, err := platformPayload(b, evidence, verifKey)
		if err != nil {
			return nil, err
		}

		payloads = append(payloads, *payload)
	}

	if o.part != partPlatform {
		payload, err := realmPayload(b, evidence)
		if err != nil {
			return nil, err
		}

		payloads = append(payloads, *payload)
	}

	return payloads, nil
}
