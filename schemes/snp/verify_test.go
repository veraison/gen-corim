// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package snp

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/gen-corim/keyutil"
	"github.com/veraison/gen-corim/scheme"
	"github.com/veraison/gen-corim/scheme/schemetest"
	cose "github.com/veraison/go-cose"
)

const (
	// The VCEK that signed testReport. It is checked against the current time
	// and valid until 2033-10-26.
	testVCEK = "../../data/snp/vcek.der"

	// a self-signed certificate AMD had no part in
	testRoot         = "../../data/certs/ca.pem"
	testIntermediate = "../../data/certs/intermediate.pem"
	testRootCRL      = "../../data/certs/crl.pem"
	testOtherCRL     = "../../data/certs/other-crl.pem"
)

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, data, 0600))

	return path
}

func Test_Generate_verification(t *testing.T) {
	raw, err := os.ReadFile(testReport)
	require.NoError(t, err)

	vcek, err := keyutil.CertificateFromFile(afero.NewOsFs(), testVCEK)
	require.NoError(t, err)

	// as GET_EXT_REPORT returns it: the report followed by a certificate table
	table := abi.CertsFromProto(&sevsnp.CertificateChain{VcekCert: vcek.Raw})
	extended := writeTemp(t, append(slices.Clone(raw), table.Marshal()...))

	tampered := slices.Clone(raw)
	tampered[0x90] ^= 0xff // the first byte of the launch measurement

	for _, tv := range []struct {
		name   string
		report string
		flags  []string
		err    string
	}{
		{name: "built-in anchors", report: testReport, flags: []string{"--key=" + testVCEK}},
		{
			name:   "anchors from a file",
			report: testReport,
			flags:  []string{"--key=" + testVCEK, "--trust-anchors=" + writeTemp(t, trust.AskArkMilanVcekBytes)},
		},
		{
			name:   "anchors of another product line",
			report: testReport,
			flags:  []string{"--key=" + testVCEK, "--trust-anchors=" + writeTemp(t, trust.AskArkGenoaVcekBytes)},
			err:    "certificate signed by unknown authority",
		},
		{
			name:   "anchors without an intermediate",
			report: testReport,
			flags:  []string{"--key=" + testVCEK, "--trust-anchors=" + testRoot},
			err:    "--trust-anchors names no AMD signing key",
		},
		{
			name:   "anchors without a root",
			report: testReport,
			flags:  []string{"--key=" + testVCEK, "--trust-anchors=" + testIntermediate},
			err:    "--trust-anchors names no AMD root key",
		},
		{name: "certificate from an extended report", report: extended},
		{
			name:   "extended report contradicting --key",
			report: extended,
			flags:  []string{"--key=" + testRoot},
			err:    "the certificate in --key is not the one the report carries",
		},
		{
			// rejected for its shape, before its signature over the report matters
			name:   "certificate AMD did not issue",
			report: testReport,
			flags:  []string{"--key=" + testRoot},
			err:    "error verifying report from " + testReport,
		},
		{name: "no certificate", report: testReport, err: "no certificate supplied"},
		{
			name:   "tampered report",
			report: writeTemp(t, tampered),
			flags:  []string{"--key=" + testVCEK},
			err:    "report signature verification error",
		},
	} {
		t.Run(tv.name, func(t *testing.T) {
			_, err := schemetest.Generate(t, New, tv.report, tv.flags...)
			if tv.err != "" {
				assert.ErrorContains(t, err, tv.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

// An AMD CRL is current for about six weeks, so none is kept as a fixture and
// applyCRLs is driven directly, with a stand-in root.
func Test_applyCRLs(t *testing.T) {
	ark, err := keyutil.CertificateFromFile(afero.NewOsFs(), testRoot)
	require.NoError(t, err)

	now := time.Date(2030, time.June, 1, 0, 0, 0, 0, time.UTC)

	for _, tv := range []struct {
		name    string
		crl     string
		policy  cose.CRLPolicy
		now     time.Time
		checked bool
		err     string
	}{
		{name: "signed by the root", crl: testRootCRL, now: now, checked: true},
		{name: "signed by another CA", crl: testOtherCRL, now: now, err: "no CRL covers the AMD root key of Milan"},
		{name: "signed by another CA, permissive", crl: testOtherCRL, policy: cose.CRLPolicyPermissive, now: now},
		{
			name:   "expired, permissive",
			crl:    testRootCRL,
			policy: cose.CRLPolicyPermissive,
			now:    now.AddDate(50, 0, 0),
			err:    "has expired",
		},
	} {
		t.Run(tv.name, func(t *testing.T) {
			loaded, err := cose.LoadTrustAnchors(os.ReadFile, nil, []string{tv.crl})
			require.NoError(t, err)

			v := &scheme.Verifier{CRLs: loaded.CRLs, CRLPolicy: tv.policy}
			opts := &verify.Options{Now: tv.now}
			root := trust.AMDRootCertsProduct("Milan")
			root.ProductCerts = &trust.ProductCerts{Ark: ark}

			err = applyCRLs(v, opts, root)
			if tv.err != "" {
				assert.ErrorContains(t, err, tv.err)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tv.checked, opts.CheckRevocations)
		})
	}
}
