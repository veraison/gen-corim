// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package generator

import (
	"crypto"
	"fmt"

	"github.com/spf13/afero"
	"github.com/veraison/corim/corim"
	"github.com/veraison/gen-corim/keyutil"
)

// sign returns uc as a COSE Sign1 message (RFC 9052), signed with the JWK in
// SigningKey. The signer comes from the meta template and the key id from the
// kid of the JWK.
func (o *Generator) sign(uc *corim.UnsignedCorim) ([]byte, error) {
	var meta corim.Meta

	if err := meta.FromJSON(o.tmpl.meta); err != nil {
		return nil, fmt.Errorf("error decoding template %s: %w", MetaTemplateName, err)
	}

	if err := meta.Valid(); err != nil {
		return nil, fmt.Errorf("error validating template %s: %w", MetaTemplateName, err)
	}

	keyJWK, err := afero.ReadFile(o.fs, o.opts.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("error loading signing key from %s: %w", o.opts.SigningKey, err)
	}

	signer, err := corim.NewSignerFromJWK(keyJWK)
	if err != nil {
		return nil, fmt.Errorf("error loading signing key from %s: %w", o.opts.SigningKey, err)
	}

	sc := corim.SignedCorim{UnsignedCorim: *uc, Meta: meta}

	kid, err := keyutil.KeyIDFromJWK(keyJWK)
	if err != nil {
		return nil, fmt.Errorf("error reading the key id from %s: %w", o.opts.SigningKey, err)
	}

	if kid != "" {
		// the UTF-8 bytes of the kid, as cocli writes it and veraison reads it
		sc.KeyID = []byte(kid)
	}

	if chainErr := o.addX5Chain(&sc, keyJWK); chainErr != nil {
		return nil, chainErr
	}

	data, err := sc.Sign(signer)
	if err != nil {
		return nil, fmt.Errorf("error signing CoRIM: %w", err)
	}

	return data, nil
}

// addX5Chain sets the x5chain header (RFC 9360) from SigningCert and
// IntermediateCerts. It rejects a certificate whose key is not the signing key
// in keyJWK.
func (o *Generator) addX5Chain(sc *corim.SignedCorim, keyJWK []byte) error {
	if o.opts.SigningCert == "" {
		return nil
	}

	// corim's AddSigningCert and AddIntermediateCerts only take DER
	cert, err := keyutil.CertificateFromFile(o.fs, o.opts.SigningCert)
	if err != nil {
		return err
	}

	signingKey, err := keyutil.PublicKeyFromBytes(keyJWK)
	if err != nil {
		return fmt.Errorf("error loading signing key from %s: %w", o.opts.SigningKey, err)
	}

	// corim does not check this, and no verifier accepts the resulting CoRIM
	if !samePublicKey(cert.PublicKey, signingKey) {
		return fmt.Errorf("the certificate in %s does not certify the signing key in %s",
			o.opts.SigningCert, o.opts.SigningKey)
	}

	sc.SigningCert = cert

	if o.opts.IntermediateCerts == "" {
		return nil
	}

	certs, err := keyutil.CertificatesFromFile(o.fs, o.opts.IntermediateCerts)
	if err != nil {
		return err
	}

	sc.IntermediateCerts = certs

	return nil
}

func samePublicKey(a, b crypto.PublicKey) bool {
	equal, ok := a.(interface{ Equal(crypto.PublicKey) bool })

	return ok && equal.Equal(b)
}
