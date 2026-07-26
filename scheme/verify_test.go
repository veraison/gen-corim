// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package scheme

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cose "github.com/veraison/go-cose"
)

const (
	keyFile      = "../data/keys/es256-pub.json"
	leafFile     = "../data/certs/iak.pem"
	caFile       = "../data/certs/ca.pem"
	otherCAFile  = "../data/certs/other-ca.pem"
	bundleFile   = "../data/certs/cert-chain.pem"
	crlFile      = "../data/certs/crl.pem"
	revokingCRL  = "../data/certs/crl-revoked.pem"
	unrelatedCRL = "../data/certs/other-crl.pem"
)

// The fixtures are valid from 2026 to 2046.
var testNow = time.Date(2030, time.June, 1, 0, 0, 0, 0, time.UTC)

func options(t *testing.T, builtin bool, args ...string) *VerifyOptions {
	t.Helper()

	o := NewVerifyOptions(VerifyConfig{HasBuiltinAnchors: builtin})

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	o.AddFlags(flags)
	require.NoError(t, flags.Parse(args))

	return &o
}

func Test_Resolve(t *testing.T) {
	const (
		key     = "--key=" + keyFile
		leaf    = "--key=" + leafFile
		anchors = "--trust-anchors=" + caFile
		builtin = "--trust-anchors=" + AnchorsBuiltin
		crl     = "--crl=" + crlFile
	)

	for _, tv := range []struct {
		name    string
		builtin bool
		args    []string
		mode    Mode
		anchors int
		err     string
	}{
		{name: "no key", mode: ModeKey},
		{name: "bare key", args: []string{key}, mode: ModeKey},
		{name: "certificate without anchors", args: []string{leaf}, mode: ModeKey},
		{name: "certificate with anchors", args: []string{leaf, anchors}, mode: ModeChain, anchors: 1},
		{name: "anchor bundle", args: []string{leaf, "--trust-anchors=" + bundleFile}, mode: ModeChain, anchors: 2},
		{name: "built-in by default", builtin: true, args: []string{leaf}, mode: ModeChain},
		{name: "built-in by name", builtin: true, args: []string{leaf, builtin}, mode: ModeChain},
		{name: "built-in without a key", builtin: true, mode: ModeChain},
		{name: "files displace built-in", builtin: true, args: []string{leaf, anchors}, mode: ModeChain, anchors: 1},
		{name: "skip-verify", args: []string{leaf, "--skip-verify"}, mode: ModeSkip},
		{name: "skip-verify over built-in", builtin: true, args: []string{leaf, "--skip-verify"}, mode: ModeSkip},

		{name: "anchors with skip-verify", args: []string{"--skip-verify", anchors}, err: "cannot be used with --skip-verify"},
		{name: "CRL with skip-verify", args: []string{"--skip-verify", crl}, err: "cannot be used with --skip-verify"},
		{
			name: "CRL policy with skip-verify", args: []string{"--skip-verify", "--crl-policy=strict"},
			err: "cannot be used with --skip-verify",
		},
		{name: "CRL policy without CRL", args: []string{leaf, anchors, "--crl-policy=strict"}, err: "it needs --crl"},
		{
			name: "unknown CRL policy", args: []string{leaf, anchors, crl, "--crl-policy=lenient"},
			err: `unknown --crl-policy "lenient"`,
		},
		{name: "CRL without anchors", args: []string{leaf, crl}, err: "it needs --trust-anchors"},
		{name: "built-in the scheme lacks", args: []string{leaf, builtin}, err: "this scheme has no built-in trust anchors"},
		{
			name: "built-in mixed with files", builtin: true, args: []string{leaf, builtin, anchors},
			err: "cannot be combined with anchor files",
		},
		{name: "anchors for a bare key", args: []string{key, anchors}, err: "--key has to name a certificate"},
		{name: "built-in for a bare key", builtin: true, args: []string{key}, err: "--key has to name a certificate"},
	} {
		t.Run(tv.name, func(t *testing.T) {
			v, err := options(t, tv.builtin, tv.args...).Resolve(afero.NewOsFs())

			if tv.err != "" {
				assert.ErrorContains(t, err, tv.err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tv.mode, v.Mode)
			assert.Len(t, v.Anchors, tv.anchors)
		})
	}
}

func Test_VerifyLeaf(t *testing.T) {
	for _, tv := range []struct {
		name string
		args []string
		now  time.Time
		err  string
	}{
		{name: "issued by the anchor", args: []string{"--trust-anchors=" + caFile}},
		{name: "issued by one anchor of a bundle", args: []string{"--trust-anchors=" + bundleFile}},
		{name: "issued by another CA", args: []string{"--trust-anchors=" + otherCAFile}, err: "unknown authority"},
		{
			name: "expired", args: []string{"--trust-anchors=" + caFile},
			now: time.Date(2047, time.January, 1, 0, 0, 0, 0, time.UTC), err: "certificate has expired",
		},
		{name: "not revoked", args: []string{"--trust-anchors=" + caFile, "--crl=" + crlFile}},
		{name: "revoked", args: []string{"--trust-anchors=" + caFile, "--crl=" + revokingCRL}, err: "is revoked"},
		{
			name: "issuer without a CRL, strict", args: []string{"--trust-anchors=" + caFile, "--crl=" + unrelatedCRL},
			err: "no CRL covers the issuer",
		},
		{
			name: "issuer without a CRL, permissive",
			args: []string{"--trust-anchors=" + caFile, "--crl=" + unrelatedCRL, "--crl-policy=permissive"},
		},
	} {
		t.Run(tv.name, func(t *testing.T) {
			v, err := options(t, false, append(tv.args, "--key="+leafFile)...).Resolve(afero.NewOsFs())
			require.NoError(t, err)

			if tv.now.IsZero() {
				tv.now = testNow
			}

			err = v.VerifyLeaf(tv.now)

			if tv.err != "" {
				assert.ErrorContains(t, err, tv.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

// crypto/x509 reads a nil root pool as the OS trust store, which must not get
// to vouch for an attestation key.
func Test_VerifyLeaf_without_anchors(t *testing.T) {
	v, err := options(t, true, "--key="+leafFile).Resolve(afero.NewOsFs())
	require.NoError(t, err)

	assert.EqualError(t, v.VerifyLeaf(testNow), "no trust anchors to verify the certificate against")
}

// A revocation list that cannot be relied on fails the check rather than
// passing for one that revokes nothing.
func Test_VerifyLeaf_stale_crl(t *testing.T) {
	v, err := options(t, false, "--key="+leafFile, "--trust-anchors="+caFile, "--crl="+crlFile).Resolve(afero.NewOsFs())
	require.NoError(t, err)

	crl := v.CRLs[0]

	crl.NextUpdate = testNow
	assert.ErrorContains(t, v.VerifyLeaf(testNow), "has expired")

	crl.NextUpdate = time.Time{}
	assert.ErrorContains(t, v.VerifyLeaf(testNow), "has no nextUpdate")
}

// Two anchors share the key that issued the leaf, but only one may sign CRLs,
// so the list revoking the leaf covers one chain and leaves the other bare.
func Test_VerifyLeaf_revocation_outweighs_an_uncovered_chain(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	issue := func(serial int64, usage x509.KeyUsage, parent *x509.Certificate) *x509.Certificate {
		name := "ca"
		if parent != nil {
			name = "leaf"
		}

		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour),
			KeyUsage: usage, BasicConstraintsValid: true, IsCA: parent == nil,
		}

		der, cerr := x509.CreateCertificate(rand.Reader, tmpl, cmp.Or(parent, tmpl), key.Public(), key)
		require.NoError(t, cerr)

		cert, cerr := x509.ParseCertificate(der)
		require.NoError(t, cerr)

		return cert
	}

	covered := issue(1, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, nil)
	uncovered := issue(2, x509.KeyUsageCertSign, nil)
	leaf := issue(3, x509.KeyUsageDigitalSignature, covered)

	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: testNow.Add(-time.Hour), NextUpdate: testNow.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: testNow}},
	}, covered, key)
	require.NoError(t, err)

	crl, err := x509.ParseRevocationList(der)
	require.NoError(t, err)

	verify := func(anchors ...*x509.Certificate) error {
		v := &Verifier{Leaf: leaf, Anchors: anchors, CRLs: []*x509.RevocationList{crl}, CRLPolicy: cose.CRLPolicyPermissive}
		return v.VerifyLeaf(testNow)
	}

	assert.NoError(t, verify(uncovered))
	assert.ErrorContains(t, verify(covered, uncovered), "is revoked")
	assert.ErrorContains(t, verify(uncovered, covered), "is revoked")
}

func Test_VerifyEvidence(t *testing.T) {
	for _, tv := range []struct {
		name     string
		args     []string
		checkErr error
		checked  bool
		noKey    bool
		err      string
	}{
		{name: "neither key nor skip-verify", err: "no key supplied"},
		{name: "skip-verify", args: []string{"--skip-verify"}, noKey: true},
		{name: "skip-verify with a key", args: []string{"--skip-verify", "--key=" + keyFile}},
		{name: "key", args: []string{"--key=" + keyFile}, checked: true},
		{
			name: "bad signature", args: []string{"--key=" + keyFile}, checkErr: errors.New("mismatch"), checked: true,
			err: "error verifying the evidence signature: mismatch",
		},
		{name: "certificate chain", args: []string{"--key=" + leafFile, "--trust-anchors=" + caFile}, checked: true},
		{
			name: "untrusted certificate", args: []string{"--key=" + leafFile, "--trust-anchors=" + otherCAFile},
			err: "error verifying the certificate in " + leafFile,
		},
	} {
		t.Run(tv.name, func(t *testing.T) {
			checked := false

			key, err := options(t, false, tv.args...).VerifyEvidence(afero.NewOsFs(), func(crypto.PublicKey) error {
				checked = true
				return tv.checkErr
			})

			assert.Equal(t, tv.checked, checked)

			if tv.err != "" {
				assert.ErrorContains(t, err, tv.err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tv.noKey, key == nil)
		})
	}
}
