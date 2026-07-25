// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package snp

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	"github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	"github.com/veraison/gen-corim/scheme"
	cose "github.com/veraison/go-cose"
)

// vlekBundles are AMD's ASVK and ARK certificates for VLEK-signed reports.
// go-sev-guest embeds them but leaves them out of its default roots.
var vlekBundles = map[string][]byte{
	"Milan": trust.AskArkMilanVlekBytes,
	"Genoa": trust.AskArkGenoaVlekBytes,
	"Turin": trust.AskArkTurinVlekBytes,
}

// noNetwork fails every fetch go-sev-guest attempts, so that verification never
// depends on the network.
type noNetwork struct{}

func (noNetwork) Get(url string) ([]byte, error) {
	return nil, fmt.Errorf("refusing to fetch %s: gen-corim makes no network calls", url)
}

// decodeReport parses a report and, for an extended report, the certificate
// table that follows it. go-sev-guest logs to stderr if asked for the table of a
// bare report.
func decodeReport(raw []byte) (*sevsnp.Report, *sevsnp.CertificateChain, error) {
	if len(raw) <= abi.ReportSize {
		report, err := abi.ReportToProto(raw)

		return report, nil, err
	}

	attestation, err := abi.ReportCertsToProto(raw)
	if err != nil {
		return nil, nil, err
	}

	return attestation.GetReport(), attestation.GetCertificateChain(), nil
}

// endorsementCert returns the VCEK or VLEK that signed the report. It comes from
// --key or from the certificate table of an extended report. If both are present
// they must be the same certificate.
func endorsementCert(v *scheme.Verifier, chain *sevsnp.CertificateChain) (*x509.Certificate, error) {
	fromReport, err := chainCert(chain)
	if err != nil {
		return nil, fmt.Errorf("error reading the certificate table: %w", err)
	}

	switch {
	case v.Leaf == nil && fromReport == nil:
		return nil, errors.New(
			"no certificate supplied: the report carries none, so use --key, " +
				"or --skip-verify to generate from an unverified report")
	case v.Leaf == nil:
		return fromReport, nil
	case fromReport == nil || v.Leaf.Equal(fromReport):
		return v.Leaf, nil
	default:
		return nil, errors.New(
			"the certificate in --key is not the one the report carries: one of the two is for another report")
	}
}

func chainCert(chain *sevsnp.CertificateChain) (*x509.Certificate, error) {
	der := chain.GetVcekCert()
	if len(der) == 0 {
		der = chain.GetVlekCert()
	}

	if len(der) == 0 {
		return nil, nil
	}

	return x509.ParseCertificate(der)
}

// verifyReport checks with go-sev-guest that:
//   - the endorsement certificate signed the report
//   - the certificate is a KDS-issued VCEK or VLEK and is currently valid
//   - the ASK and ARK of its product line certify it
//   - no CRL given with --crl revokes the ASK
func verifyReport(v *scheme.Verifier, report *sevsnp.Report, chain *sevsnp.CertificateChain) error {
	cert, err := endorsementCert(v, chain)
	if err != nil {
		return err
	}

	info, err := abi.ParseSignerInfo(report.GetSignerInfo())
	if err != nil {
		return fmt.Errorf("error parsing the signer info: %w", err)
	}

	root, err := trustedRoots(v, report, cert, info.SigningKey)
	if err != nil {
		return err
	}

	opts := &verify.Options{
		DisableCertFetching: true,
		Getter:              noNetwork{},
		Now:                 time.Now(),
	}

	if root != nil {
		if err := applyCRLs(v, opts, root); err != nil {
			return err
		}

		opts.TrustedRoots = map[string][]*trust.AMDRootCerts{root.GetProductLine(): {root}}
	}

	attestation := &sevsnp.Attestation{Report: report, CertificateChain: &sevsnp.CertificateChain{}}

	if info.SigningKey == abi.VlekReportSigner {
		attestation.CertificateChain.VlekCert = cert.Raw
	} else {
		attestation.CertificateChain.VcekCert = cert.Raw
	}

	return verify.SnpAttestation(attestation, opts)
}

// productLine returns the CPU generation whose trust anchors apply. A v3 report
// states it. An older report only has it in the endorsement certificate.
func productLine(report *sevsnp.Report, cert *x509.Certificate, signer abi.ReportSigner) (string, error) {
	if fms := report.GetCpuid1EaxFms(); fms != 0 {
		return kds.ProductLineFromFms(fms), nil
	}

	exts, err := kds.CertificateExtensions(cert, signer)
	if err != nil {
		return "", fmt.Errorf("error reading the KDS extensions of the certificate: %w", err)
	}

	product, err := kds.ParseProductName(exts.ProductName, signer)
	if err != nil {
		return "", fmt.Errorf("error reading the product name of the certificate: %w", err)
	}

	return kds.ProductLine(product), nil
}

// trustedRoots returns the ASK and ARK to verify against:
//   - the --trust-anchors certificates, if given
//   - the built-in VLEK bundle for a VLEK-signed report
//   - the built-in VCEK roots, if a CRL has to be attached to them
//   - nil otherwise, which makes go-sev-guest use its own embedded roots
func trustedRoots(
	v *scheme.Verifier, report *sevsnp.Report, cert *x509.Certificate, signer abi.ReportSigner,
) (*trust.AMDRootCerts, error) {
	if len(v.Anchors) == 0 && signer != abi.VlekReportSigner && len(v.CRLs) == 0 {
		return nil, nil
	}

	line, err := productLine(report, cert, signer)
	if err != nil {
		return nil, err
	}

	if len(v.Anchors) > 0 {
		return rootsFromAnchors(v.Anchors, line)
	}

	if signer == abi.VlekReportSigner {
		bundle, ok := vlekBundles[line]
		if !ok {
			return nil, fmt.Errorf("no built-in VLEK trust anchors for %s: supply them with --trust-anchors", line)
		}

		root := trust.AMDRootCertsProduct(line)
		if err = root.FromKDSCertBytes(bundle); err != nil {
			return nil, fmt.Errorf("error reading the built-in VLEK trust anchors for %s: %w", line, err)
		}

		return root, nil
	}

	root, err := trust.GetDefaultRootCerts(line)
	if err != nil {
		return nil, fmt.Errorf("%w: supply them with --trust-anchors", err)
	}

	return root, nil
}

// rootsFromAnchors gives the --trust-anchors certificates the roles go-sev-guest
// expects:
//   - ARK: the self-signed certificate
//   - ASVK: a certificate whose common name starts with SEV-VLEK
//   - ASK: any other
func rootsFromAnchors(anchors []*x509.Certificate, line string) (*trust.AMDRootCerts, error) {
	root := trust.AMDRootCertsProduct(line)
	root.ProductCerts = &trust.ProductCerts{}

	for _, cert := range anchors {
		switch {
		case cert.CheckSignatureFrom(cert) == nil:
			root.ProductCerts.Ark = cert
		case strings.HasPrefix(cert.Subject.CommonName, "SEV-VLEK"):
			root.ProductCerts.Asvk = cert
		default:
			root.ProductCerts.Ask = cert
		}
	}

	if root.ProductCerts.Ark == nil {
		return nil, fmt.Errorf("--trust-anchors names no AMD root key: expected a self-signed ARK for %s", line)
	}

	if root.ProductCerts.Ask == nil && root.ProductCerts.Asvk == nil {
		return nil, fmt.Errorf("--trust-anchors names no AMD signing key: expected an ASK or ASVK for %s", line)
	}

	return root, nil
}

// applyCRLs gives go-sev-guest the --crl list that the ARK signed. go-sev-guest
// checks only the ASK against it. A list that is not valid at opts.Now is an
// error, because go-sev-guest would otherwise fetch one.
func applyCRLs(v *scheme.Verifier, opts *verify.Options, root *trust.AMDRootCerts) error {
	if len(v.CRLs) == 0 {
		return nil
	}

	matched := scheme.CRLsSignedBy(v.CRLs, root.ProductCerts.Ark)
	if len(matched) == 0 {
		if v.CRLPolicy == cose.CRLPolicyPermissive {
			return nil
		}

		return fmt.Errorf("no CRL covers the AMD root key of %s", root.GetProductLine())
	}

	// a matching list that is not valid fails under either policy
	var lastErr error

	for _, crl := range matched {
		if lastErr = scheme.CheckCRLValidity(crl, opts.Now); lastErr != nil {
			continue
		}

		root.CRL = crl
		opts.CheckRevocations = true

		return nil
	}

	return lastErr
}
