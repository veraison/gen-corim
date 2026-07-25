// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package keyutil loads public keys and X.509 certificates.
package keyutil

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/spf13/afero"
	"github.com/veraison/corim/comid"
)

const certPEMBlock = "CERTIFICATE"

// PublicKeyFromBytes returns the public key in data, which is one of:
//   - a JWK (RFC 7517), public or private
//   - a PEM block of type PUBLIC KEY, CERTIFICATE, PRIVATE KEY or EC PRIVATE KEY
//   - a DER SubjectPublicKeyInfo
//
// A private key gives its public half.
func PublicKeyFromBytes(data []byte) (crypto.PublicKey, error) {
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		return publicKeyFromPEM(data)
	}

	if json.Valid(data) {
		return publicKeyFromJWK(data)
	}

	return x509.ParsePKIXPublicKey(data)
}

// CertificateFromFile loads one X.509 certificate, PEM or DER.
func CertificateFromFile(fs afero.Fs, path string) (*x509.Certificate, error) {
	data, err := afero.ReadFile(fs, path)
	if err != nil {
		return nil, fmt.Errorf("error loading certificate from %s: %w", path, err)
	}

	cert, err := CertificateFromBytes(data)
	if err != nil {
		return nil, fmt.Errorf("error loading certificate from %s: %w", path, err)
	}

	return cert, nil
}

// CertificateFromBytes parses one X.509 certificate, PEM or DER.
func CertificateFromBytes(data []byte) (*x509.Certificate, error) {
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("no PEM block found")
		}

		if block.Type != certPEMBlock {
			return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
		}

		data = block.Bytes
	}

	return x509.ParseCertificate(data)
}

// CertificatesFromFile loads one or more X.509 certificates, concatenated PEM or
// concatenated DER, in file order.
func CertificatesFromFile(fs afero.Fs, path string) ([]*x509.Certificate, error) {
	data, err := afero.ReadFile(fs, path)
	if err != nil {
		return nil, fmt.Errorf("error loading certificates from %s: %w", path, err)
	}

	if bytes.Contains(data, []byte("-----BEGIN ")) {
		if data, err = certDERFromPEM(data); err != nil {
			return nil, fmt.Errorf("error loading certificates from %s: %w", path, err)
		}
	}

	certs, err := x509.ParseCertificates(data)
	if err != nil {
		return nil, fmt.Errorf("error loading certificates from %s: %w", path, err)
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("error loading certificates from %s: no certificate found", path)
	}

	return certs, nil
}

// KeyIDFromJWK returns the kid of a JWK (RFC 7517), or "" if it has none.
func KeyIDFromJWK(data []byte) (string, error) {
	key, err := jwk.ParseKey(data)
	if err != nil {
		return "", err
	}

	return key.KeyID(), nil
}

// PKIXBase64Key returns pk as a tagged-pkix-base64-key-type, the PEM encoded
// SubjectPublicKeyInfo of draft-ietf-rats-corim-12 section 5.1.4.6.
func PKIXBase64Key(pk crypto.PublicKey) (*comid.CryptoKey, error) {
	der, err := x509.MarshalPKIXPublicKey(pk)
	if err != nil {
		return nil, fmt.Errorf("error marshaling public key: %w", err)
	}

	key, err := comid.NewPKIXBase64Key(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	if err != nil {
		return nil, fmt.Errorf("error creating verification key: %w", err)
	}

	return key, nil
}

// certDERFromPEM returns the concatenated DER of the CERTIFICATE blocks in data.
func certDERFromPEM(data []byte) ([]byte, error) {
	var der []byte

	rest := data

	for len(bytes.TrimSpace(rest)) > 0 {
		var block *pem.Block

		if block, rest = pem.Decode(rest); block == nil {
			return nil, fmt.Errorf("no PEM block found")
		}

		if block.Type != certPEMBlock {
			return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
		}

		der = append(der, block.Bytes...)
	}

	return der, nil
}

func publicKeyFromJWK(data []byte) (crypto.PublicKey, error) {
	var key any

	if err := jwk.ParseRawKey(data, &key); err != nil {
		return nil, err
	}

	return publicPart(key)
}

func publicKeyFromPEM(data []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}

	switch block.Type {
	case "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(block.Bytes)
	case certPEMBlock:
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return publicPart(key)
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return publicPart(key)
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
}

// publicPart returns the public half of a private key, and a public key
// unchanged.
func publicPart(key any) (crypto.PublicKey, error) {
	if private, ok := key.(interface{ Public() crypto.PublicKey }); ok {
		return private.Public(), nil
	}

	return key, nil
}
