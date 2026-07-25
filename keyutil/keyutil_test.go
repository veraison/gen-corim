// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package keyutil

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	privateJWK = "../data/keys/es256-priv.json"
	publicJWK  = "../data/keys/es256-pub.json"
	// certFile certifies the key of publicJWK.
	certFile = "../data/certs/iak.pem"
)

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err)

	return data
}

func Test_PublicKeyFromBytes_forms(t *testing.T) {
	var private ecdsa.PrivateKey
	require.NoError(t, jwk.ParseRawKey(readFile(t, privateJWK), &private))

	pkix, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(&private)
	require.NoError(t, err)

	sec1, err := x509.MarshalECPrivateKey(&private)
	require.NoError(t, err)

	pemOf := func(blockType string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	}

	for name, data := range map[string][]byte{
		"private JWK":     readFile(t, privateJWK),
		"public JWK":      readFile(t, publicJWK),
		"PEM public key":  pemOf("PUBLIC KEY", pkix),
		"PEM certificate": readFile(t, certFile),
		"PEM PKCS#8":      pemOf("PRIVATE KEY", pkcs8),
		"PEM SEC1":        pemOf("EC PRIVATE KEY", sec1),
		"DER":             pkix,
	} {
		t.Run(name, func(t *testing.T) {
			pk, perr := PublicKeyFromBytes(data)
			require.NoError(t, perr)
			assert.True(t, private.PublicKey.Equal(pk))
		})
	}

	_, err = PublicKeyFromBytes(pemOf("DH PARAMETERS", pkix))
	assert.ErrorContains(t, err, `unsupported PEM block type "DH PARAMETERS"`)
}

func Test_CertificatesFromFile(t *testing.T) {
	fs := afero.NewOsFs()

	intermediate, err := CertificateFromFile(fs, "../data/certs/intermediate.pem")
	require.NoError(t, err)

	ca, err := CertificateFromFile(fs, "../data/certs/ca.pem")
	require.NoError(t, err)

	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "chain.der", append(intermediate.Raw, ca.Raw...), 0644))

	const keyPEM = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
	require.NoError(t, afero.WriteFile(mem, "key.pem", []byte(keyPEM), 0644))
	require.NoError(t, afero.WriteFile(mem, "mixed.pem", append(readFile(t, certFile), keyPEM...), 0644))

	for _, tv := range []struct {
		fs   afero.Fs
		path string
	}{
		{fs, "../data/certs/cert-chain.pem"},
		{mem, "chain.der"},
	} {
		certs, cerr := CertificatesFromFile(tv.fs, tv.path)
		require.NoError(t, cerr, tv.path)
		require.Len(t, certs, 2, tv.path)
		assert.True(t, certs[0].Equal(intermediate), tv.path)
		assert.True(t, certs[1].Equal(ca), tv.path)
	}

	// a block that is not a certificate fails the bundle rather than truncating it
	_, err = CertificatesFromFile(mem, "mixed.pem")
	assert.ErrorContains(t, err, `unsupported PEM block type "PUBLIC KEY"`)

	_, err = CertificateFromFile(mem, "key.pem")
	assert.ErrorContains(t, err, `error loading certificate from key.pem: unsupported PEM block type "PUBLIC KEY"`)
}

func Test_KeyIDFromJWK(t *testing.T) {
	data := readFile(t, privateJWK)

	kid, err := KeyIDFromJWK(data)
	require.NoError(t, err)
	assert.Empty(t, kid)

	kid, err = KeyIDFromJWK(append([]byte(`{"kid": "acme-signing-key",`), data[1:]...))
	require.NoError(t, err)
	assert.Equal(t, "acme-signing-key", kid)
}

func Test_PKIXBase64Key_round_trip(t *testing.T) {
	pk, err := PublicKeyFromBytes(readFile(t, publicJWK))
	require.NoError(t, err)

	key, err := PKIXBase64Key(pk)
	require.NoError(t, err)

	back, err := PublicKeyFromBytes([]byte(key.String()))
	require.NoError(t, err)
	assert.True(t, pk.(*ecdsa.PublicKey).Equal(back))
}
