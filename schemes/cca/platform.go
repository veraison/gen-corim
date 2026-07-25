// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package cca

import (
	"errors"
	"fmt"

	"github.com/veraison/ccatoken"
	ccaplatform "github.com/veraison/ccatoken/platform"
	"github.com/veraison/corim/comid"
	corimcca "github.com/veraison/corim/profiles/arm-cca"
	"github.com/veraison/corim/profiles/common/arm"
	"github.com/veraison/gen-corim/scheme"
	genpsa "github.com/veraison/gen-corim/schemes/psa"
	"github.com/veraison/psatoken"
)

func platformPayload(
	b scheme.ComidBuilder, evidence *ccatoken.Evidence, verifKey *comid.CryptoKey,
) (*scheme.Payload, error) {
	// never nil: ccatoken.Evidence.Validate makes both claim sets mandatory
	claims := evidence.PlatformClaims

	m, err := b.NewComid(corimcca.PlatformProfileURI)
	if err != nil {
		return nil, err
	}

	if err := addPlatformTriples(m, claims, verifKey); err != nil {
		return nil, err
	}

	if err := m.Valid(); err != nil {
		return nil, fmt.Errorf("error validating the generated platform CoMID: %w", err)
	}

	return &scheme.Payload{
		Profile: corimcca.PlatformProfileURI,
		Label:   partPlatform,
		Comids:  []*comid.Comid{m},
	}, nil
}

// addPlatformTriples adds the reference value triple and, if verifKey is set,
// the attestation verification key triple (section 3.1.4) for the instance of
// the token.
func addPlatformTriples(
	m *comid.Comid, claims ccaplatform.IClaims, verifKey *comid.CryptoKey,
) error {
	implID, err := claims.GetImplID()
	if err != nil {
		return fmt.Errorf("error extracting implementation ID: %w", err)
	}

	classID, err := arm.NewImplIDClassID(implID)
	if err != nil {
		return fmt.Errorf("error creating implementation ID: %w", err)
	}

	class := &comid.Class{ClassID: classID}

	measurements, err := platformMeasurements(claims)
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

	instance, err := arm.NewInstancePlatformInstanceID(instID)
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

// platformMeasurements returns the measurements of
// draft-ydb-rats-cca-endorsements-04 section 3.1.3:
//   - one cca.software-component per software component
//   - cca.platform-config
//   - cca.platform-manufacturing-config and the cca.rotpk measurements, which
//     only a v2 token can carry
//
// Every digest must agree with the platform hash algorithm ID
// (draft-ffm-rats-cca-token-05 section 4.9.2).
func platformMeasurements(claims ccaplatform.IClaims) (*comid.Measurements, error) {
	components, err := claims.GetSoftwareComponents()
	if err != nil {
		return nil, fmt.Errorf("error extracting software components: %w", err)
	}

	hashAlgID, err := claims.GetHashAlgID()
	if err != nil {
		return nil, fmt.Errorf("error extracting the platform hash algorithm: %w", err)
	}

	measurements, err := genpsa.SwComponentMeasurements(
		components, corimcca.CCASoftwareComponentMkey, hashAlgID)
	if err != nil {
		return nil, err
	}

	config, err := claims.GetConfig()
	if err != nil {
		return nil, fmt.Errorf("error extracting the platform configuration: %w", err)
	}

	configMeasurement, err := maskedMeasurement(corimcca.CCAPlatformConfigMkey, config)
	if err != nil {
		return nil, err
	}

	measurements.Add(configMeasurement)

	mfgConfig, err := claims.GetManufacturingConfig()
	if err = psatoken.FilterError(mfgConfig, err); err != nil {
		return nil, fmt.Errorf("error extracting the platform manufacturing configuration: %w", err)
	}

	if mfgConfig != nil {
		mfgMeasurement, err := maskedMeasurement(corimcca.CCAPlatformManufacturingConfigKey, mfgConfig)
		if err != nil {
			return nil, err
		}

		measurements.Add(mfgMeasurement)
	}

	if err := addTBBRoTPKMeasurements(measurements, claims); err != nil {
		return nil, err
	}

	return measurements, nil
}

// addTBBRoTPKMeasurements adds one "cca.rotpk.<name>.<index>" measurement per
// TBB RoTPK of the token, with the hash as a tagged-bytes key. Two entries for
// one name and index are an error.
func addTBBRoTPKMeasurements(measurements *comid.Measurements, claims ccaplatform.IClaims) error {
	items, err := claims.GetTBBRoTPK()
	if err = psatoken.FilterError(items, err); err != nil {
		return fmt.Errorf("error extracting the TBB RoTPK: %w", err)
	}

	seen := make(map[string]bool, len(items))

	for i, item := range items {
		name, err := item.GetName()
		if err != nil {
			return fmt.Errorf("TBB RoTPK at index %d: name: %w", i, err)
		}

		index, err := item.GetIndex()
		if err != nil {
			return fmt.Errorf("TBB RoTPK at index %d: index: %w", i, err)
		}

		hash, err := item.GetHash()
		if err != nil {
			return fmt.Errorf("TBB RoTPK at index %d: hash: %w", i, err)
		}

		mkey := fmt.Sprintf("cca.rotpk.%s.%d", name, index)
		if seen[mkey] {
			return fmt.Errorf("the token reports more than one TBB RoTPK for %s", mkey)
		}

		seen[mkey] = true

		measurement, err := comid.NewMeasurement(mkey, comid.StringType)
		if err != nil {
			return err
		}

		key, err := comid.NewCryptoKeyTaggedBytes(hash)
		if err != nil {
			return fmt.Errorf("error creating the %s key: %w", mkey, err)
		}

		measurements.Add(measurement.AddCryptoKey(key))
	}

	return nil
}

// maskedMeasurement returns value as a masked raw value under mkey. The mask is
// all ones, because every bit of a configuration is significant.
func maskedMeasurement(mkey string, value []byte) (*comid.Measurement, error) {
	if len(value) == 0 {
		return nil, fmt.Errorf("the token carries an empty %s", mkey)
	}

	measurement, err := comid.NewMeasurement(mkey, comid.StringType)
	if err != nil {
		return nil, err
	}

	rawValue, err := comid.NewMaskedRawValue(value)
	if err != nil {
		return nil, fmt.Errorf("error adding the %s: %w", mkey, err)
	}

	measurement.Val.RawValue = rawValue

	return measurement, nil
}
