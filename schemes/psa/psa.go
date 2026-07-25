// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package psa generates PSA endorsements (draft-fdb-rats-psa-endorsements-10)
// from a PSA attestation token (RFC 9783).
package psa

import (
	"errors"
	"fmt"

	"github.com/spf13/afero"
	"github.com/veraison/corim/comid"
	corimpsa "github.com/veraison/corim/profiles/arm-psa"
	"github.com/veraison/corim/profiles/common/arm"
	"github.com/veraison/gen-corim/scheme"
	"github.com/veraison/psatoken"
)

// Scheme generates the reference values and the attestation verification key of
// a PSA attester.
type Scheme struct {
	scheme.VerifyOptions
}

// New returns a PSA scheme with its own flag state.
func New() scheme.Scheme {
	return &Scheme{
		VerifyOptions: scheme.NewVerifyOptions(scheme.VerifyConfig{
			KeyUsage: "IAK public key or certificate, in JWK, PEM or DER format, used to verify the token",
		}),
	}
}

func (o *Scheme) Use() string { return "psa <token-file>" }

func (o *Scheme) Short() string { return "generate PSA endorsements from a PSA token" }

func (o *Scheme) Long() string {
	return `Generate PSA endorsements from a PSA attestation token.

The software components of the token become the reference values of the
generated CoRIM, and the key supplied with --key becomes its attestation
verification key. The token signature is checked against that key first, unless
--skip-verify is given.

	gen-corim psa token.cbor --key=iak-pub.json --template-dir=templates

--key may name an IAK certificate rather than a bare key. Given
--trust-anchors, the certificate is verified to those anchors before its key is
trusted, and --crl checks the chain against a revocation list. Without
--trust-anchors the certificate is only a container for the key, and nothing
vouches for it.

	gen-corim psa token.cbor --key=iak.pem --trust-anchors=ca.pem \
		--template-dir=templates
`
}

// Generate decodes the token, verifies its signature and returns one CoMID.
func (o *Scheme) Generate(fs afero.Fs, b scheme.ComidBuilder, tokenFile string) ([]scheme.Payload, error) {
	token, err := afero.ReadFile(fs, tokenFile)
	if err != nil {
		return nil, fmt.Errorf("error loading token from %s: %w", tokenFile, err)
	}

	evidence, err := psatoken.DecodeAndValidateEvidenceFromCOSE(token)
	if err != nil {
		return nil, fmt.Errorf("error decoding token from %s: %w", tokenFile, err)
	}

	verifKey, err := o.VerifyEvidence(fs, evidence.Verify)
	if err != nil {
		return nil, err
	}

	m, err := b.NewComid(corimpsa.ProfileURI)
	if err != nil {
		return nil, err
	}

	if err := addTriples(m, evidence.Claims, verifKey); err != nil {
		return nil, err
	}

	if err := m.Valid(); err != nil {
		return nil, fmt.Errorf("error validating the generated CoMID: %w", err)
	}

	return []scheme.Payload{{
		Profile: corimpsa.ProfileURI,
		Comids:  []*comid.Comid{m},
	}}, nil
}

// addTriples adds the reference value triple (section 3.3) and, if verifKey is
// set, the attestation verification key triple (section 3.4) for the instance of
// the token.
func addTriples(m *comid.Comid, claims psatoken.IClaims, verifKey *comid.CryptoKey) error {
	implID, err := claims.GetImplID()
	if err != nil {
		return fmt.Errorf("error extracting implementation ID: %w", err)
	}

	class := arm.NewClassImplID(implID)

	components, err := claims.GetSoftwareComponents()
	if err != nil {
		return fmt.Errorf("error extracting software components: %w", err)
	}

	// a PSA token has no token-wide hash algorithm claim
	measurements, err := SwComponentMeasurements(components, corimpsa.PSASoftwareComponentMkey, "")
	if err != nil {
		return err
	}

	if m.AddReferenceValue(&comid.ValueTriple{
		Environment:  comid.Environment{Class: class},
		Measurements: *measurements,
	}) == nil {
		return errors.New("error adding the reference value")
	}

	if verifKey == nil {
		return nil
	}

	instID, err := claims.GetInstID()
	if err != nil {
		return fmt.Errorf("error extracting instance ID: %w", err)
	}

	instance, err := comid.NewUEIDInstance(instID)
	if err != nil {
		return fmt.Errorf("error creating instance ID: %w", err)
	}

	keys := comid.NewCryptoKeys().Add(verifKey)

	if m.AddAttestVerifKey(&comid.KeyTriple{
		Environment: comid.Environment{Class: class, Instance: instance},
		VerifKeys:   *keys,
	}) == nil {
		return errors.New("error adding the attestation verification key")
	}

	return nil
}

// SwComponentMeasurements returns one measurement per software component (RFC
// 9783 section 4.4.1) under mkey, with:
//   - the measurement value as digest
//   - the signer ID as tagged-bytes key
//   - the measurement type as name and the version, if the component has them
//
// hashAlgID is the token-wide hash algorithm and may be empty. The measurement
// description of a component (section 4.4.1.5) takes precedence over it. The CCA
// platform profile uses the same shape under its own mkey.
func SwComponentMeasurements(
	components []psatoken.ISwComponent, mkey, hashAlgID string,
) (*comid.Measurements, error) {
	if len(components) == 0 {
		return nil, errors.New("the token carries no software components")
	}

	measurements := comid.NewMeasurements()

	for i, component := range components {
		measurement, err := swComponentMeasurement(component, mkey, hashAlgID)
		if err != nil {
			return nil, fmt.Errorf("software component at index %d: %w", i, err)
		}

		measurements.Add(measurement)
	}

	return measurements, nil
}

func swComponentMeasurement(
	component psatoken.ISwComponent, mkey, hashAlgID string,
) (*comid.Measurement, error) {
	measurement, err := comid.NewMeasurement(mkey, comid.StringType)
	if err != nil {
		return nil, err
	}

	value, err := component.GetMeasurementValue()
	if err != nil {
		return nil, fmt.Errorf("error extracting measurement value: %w", err)
	}

	name := hashAlgID
	if desc, derr := component.GetMeasurementDesc(); derr == nil && desc != "" {
		name = desc
	}

	algID, err := scheme.DigestAlgorithm(value, name)
	if err != nil {
		return nil, err
	}

	if measurement.AddDigest(algID, value) == nil {
		return nil, errors.New("error adding the measurement value")
	}

	signerID, err := component.GetSignerID()
	if err != nil {
		return nil, fmt.Errorf("error extracting signer ID: %w", err)
	}

	signerKey, err := comid.NewCryptoKeyTaggedBytes(signerID)
	if err != nil {
		return nil, fmt.Errorf("error creating signer ID: %w", err)
	}

	measurement.AddCryptoKey(signerKey)

	if measurementType, err := component.GetMeasurementType(); err == nil {
		measurement.SetName(measurementType)
	}

	if version, err := component.GetVersion(); err == nil {
		measurement.Val.Ver = comid.NewVersion().SetVersion(version)
	}

	return measurement, nil
}
