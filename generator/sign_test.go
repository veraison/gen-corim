// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package generator

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/corim"
	cose "github.com/veraison/go-cose"
)

const (
	testMetaTemplate = `{"signer": {"name": "ACME Ltd.", "uri": "https://acme.example"}}`

	testSigningKey = `{
    "kty": "EC",
    "crv": "P-256",
    "kid": "acme-signing-key",
    "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
    "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
    "d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE"
}`
)

// signingFs adds to testFs what signing needs: the meta template, the signing
// key, its certificate in cert.pem and the root that issued it in root.der.
func signingFs(t *testing.T) (afero.Fs, *x509.Certificate) {
	t.Helper()

	var signingKey ecdsa.PrivateKey
	require.NoError(t, jwk.ParseRawKey([]byte(testSigningKey), &signingKey))

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	root := issue(t, rootKey.Public(), rootKey, nil)
	leaf := issue(t, signingKey.Public(), rootKey, root)

	fs := testFs(t)

	require.NoError(t, afero.WriteFile(fs, "templates/"+MetaTemplateName, []byte(testMetaTemplate), 0644))
	require.NoError(t, afero.WriteFile(fs, "key.json", []byte(testSigningKey), 0644))
	require.NoError(t, afero.WriteFile(fs, "cert.pem",
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0644))
	require.NoError(t, afero.WriteFile(fs, "root.der", root.Raw, 0644))

	return fs, root
}

// issue creates a certificate for pub signed by issuerKey, a self-signed CA if
// parent is nil.
func issue(t *testing.T, pub crypto.PublicKey, issuerKey *ecdsa.PrivateKey, parent *x509.Certificate) *x509.Certificate {
	t.Helper()

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "leaf"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	if parent == nil {
		tmpl.Subject.CommonName = "root"
		tmpl.IsCA = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
		parent = tmpl
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, issuerKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return cert
}

func Test_New_signing_errors(t *testing.T) {
	for _, tv := range []struct {
		name     string
		set      func(*Options)
		expected string
	}{
		{
			name:     "signed JSON",
			set:      func(o *Options) { o.SigningKey, o.Format = "key.json", FormatJSON },
			expected: "a signed CoRIM cannot be serialized as JSON",
		},
		{
			name:     "certificate without a key",
			set:      func(o *Options) { o.SigningCert = "cert.pem" },
			expected: "a signing certificate is only meaningful with a signing key",
		},
		{
			name:     "intermediates without a certificate",
			set:      func(o *Options) { o.SigningKey, o.IntermediateCerts = "key.json", "root.der" },
			expected: "intermediate certificates are only meaningful with a signing certificate",
		},
		{
			// testFs has none, which every unsigned test relies on
			name:     "no meta template",
			set:      func(o *Options) { o.SigningKey = "key.json" },
			expected: "error loading template templates/" + MetaTemplateName,
		},
	} {
		t.Run(tv.name, func(t *testing.T) {
			opts := testOptions()
			tv.set(opts)

			_, err := New(testFs(t), opts, "test")
			assert.ErrorContains(t, err, tv.expected)
		})
	}
}

func Test_Write_signed(t *testing.T) {
	fs, root := signingFs(t)

	opts := testOptions()
	opts.SigningKey = "key.json"
	opts.SigningCert = "cert.pem"
	opts.IntermediateCerts = "root.der"

	paths, err := writeTestRun(t, fs, opts, "")
	require.NoError(t, err)

	data, err := afero.ReadFile(fs, paths[0])
	require.NoError(t, err)

	var sc corim.SignedCorim
	require.NoError(t, sc.FromCOSE(data))

	assert.Equal(t, "ACME Ltd.", sc.Meta.Signer.Name)
	assert.Equal(t, []byte("acme-signing-key"), sc.KeyID)
	require.Len(t, sc.IntermediateCerts, 1)
	assert.Equal(t, root.Raw, sc.IntermediateCerts[0].Raw)
	assert.NoError(t, sc.VerifyWithX5Chain(cose.TrustAnchors{
		Anchors:        []*x509.Certificate{root},
		RevocationMode: cose.RevocationDisabled,
	}, nil))
}

func Test_Write_signed_rejects_a_certificate_for_another_key(t *testing.T) {
	fs, _ := signingFs(t)

	opts := testOptions()
	opts.SigningKey = "key.json"
	opts.SigningCert = "root.der"

	_, err := writeTestRun(t, fs, opts, "")
	assert.EqualError(t, err, "the certificate in root.der does not certify the signing key in key.json")
}
