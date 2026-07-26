// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package scheme

import (
	"cmp"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/spf13/afero"
	"github.com/spf13/pflag"
	"github.com/veraison/corim/comid"
	"github.com/veraison/gen-corim/keyutil"
	cose "github.com/veraison/go-cose"
)

// AnchorsBuiltin is the --trust-anchors value that selects the trust anchors a
// scheme ships. A file of that name is reachable as ./builtin.
const AnchorsBuiltin = "builtin"

const (
	crlPolicyStrict     = "strict"
	crlPolicyPermissive = "permissive"
)

var errRevoked = errors.New("is revoked")

// VerifyConfig is how a scheme adapts VerifyOptions.
type VerifyConfig struct {
	// KeyUsage is the help text of --key.
	KeyUsage string
	// HasBuiltinAnchors says that the scheme ships trust anchors. They are then
	// the default.
	HasBuiltinAnchors bool
}

// VerifyOptions holds the verification flags --key, --skip-verify,
// --trust-anchors, --crl and --crl-policy. A scheme embeds it and calls
// VerifyEvidence, or Resolve if its evidence format has verification rules of
// its own.
type VerifyOptions struct {
	cfg         VerifyConfig
	keyFile     string
	skipVerify  bool
	anchorFiles []string
	crlFiles    []string
	crlPolicy   string
}

func NewVerifyOptions(cfg VerifyConfig) VerifyOptions {
	return VerifyOptions{cfg: cfg}
}

func (o *VerifyOptions) AddFlags(flags *pflag.FlagSet) {
	anchorsUsage := "trust anchors the certificate is verified against, in PEM or DER format"
	if o.cfg.HasBuiltinAnchors {
		anchorsUsage += `, or "` + AnchorsBuiltin + `" for the ones built in, which is the default`
	}

	flags.StringVarP(&o.keyFile, "key", "k", "", o.cfg.KeyUsage)
	flags.BoolVar(&o.skipVerify, "skip-verify", false, "do not check the evidence signature")
	flags.StringArrayVar(&o.anchorFiles, "trust-anchors", nil, anchorsUsage)
	flags.StringArrayVar(&o.crlFiles, "crl", nil,
		"certificate revocation list, in PEM or DER format, checked against the certificate chain")
	flags.StringVar(&o.crlPolicy, "crl-policy", "",
		"what to do when no --crl matches an issuer in the chain: strict, the default, fails and permissive skips")
}

// Valid rejects:
//   - --trust-anchors, --crl or --crl-policy together with --skip-verify
//   - --crl-policy without --crl, or with a value other than strict or
//     permissive
//   - --trust-anchors=builtin for a scheme without built-in anchors, or mixed
//     with files
//   - --crl without trust anchors to build a chain from
//
// It does not require --key, which is up to the scheme.
func (o *VerifyOptions) Valid() error {
	if o.skipVerify && (len(o.anchorFiles) > 0 || len(o.crlFiles) > 0 || o.crlPolicy != "") {
		return errors.New("--trust-anchors, --crl and --crl-policy cannot be used with --skip-verify, which checks nothing")
	}

	if o.crlPolicy != "" {
		if len(o.crlFiles) == 0 {
			return errors.New("--crl-policy only applies to a revocation list, so it needs --crl")
		}

		if o.crlPolicy != crlPolicyStrict && o.crlPolicy != crlPolicyPermissive {
			return fmt.Errorf("unknown --crl-policy %q: expected %s or %s",
				o.crlPolicy, crlPolicyStrict, crlPolicyPermissive)
		}
	}

	if slices.Contains(o.anchorFiles, AnchorsBuiltin) {
		if !o.cfg.HasBuiltinAnchors {
			return fmt.Errorf("--trust-anchors=%s: this scheme has no built-in trust anchors, so name a file",
				AnchorsBuiltin)
		}

		if len(o.anchorFiles) > 1 {
			return fmt.Errorf("--trust-anchors=%s cannot be combined with anchor files: one set of anchors or the other",
				AnchorsBuiltin)
		}
	}

	if len(o.crlFiles) > 0 && len(o.anchorFiles) == 0 && !o.cfg.HasBuiltinAnchors {
		return errors.New("--crl is checked against a certificate chain, so it needs --trust-anchors")
	}

	return nil
}

// Mode is how much of the evidence is verified.
type Mode int

const (
	// ModeSkip checks nothing (--skip-verify).
	ModeSkip Mode = iota
	// ModeKey checks the evidence signature against the key. A certificate is
	// not validated.
	ModeKey
	// ModeChain validates the certificate chain to the trust anchors, then
	// checks the signature.
	ModeChain
)

// Verifier is the loaded form of the verification flags.
type Verifier struct {
	Mode Mode
	// Key is the key of --key, nil without the flag.
	Key crypto.PublicKey
	// Leaf is the certificate of --key, nil for a bare key.
	Leaf *x509.Certificate
	// Anchors are the certificates of --trust-anchors. In ModeChain an empty
	// list means the scheme's built-in anchors.
	Anchors   []*x509.Certificate
	CRLs      []*x509.RevocationList
	CRLPolicy cose.CRLPolicy
}

// VerifyEvidence verifies evidence that is signed by the key of --key.
//   - Without --key it fails, unless --skip-verify is set.
//   - In ModeChain it validates the certificate with VerifyLeaf.
//   - Unless --skip-verify is set it calls check, which must verify the evidence
//     signature against the key.
//
// It returns the key for an attestation verification key triple, or nil if no
// key was given.
func (o *VerifyOptions) VerifyEvidence(fs afero.Fs, check func(crypto.PublicKey) error) (*comid.CryptoKey, error) {
	if o.keyFile == "" && !o.skipVerify {
		return nil, errors.New("no key supplied: use --key, or --skip-verify to generate from unverified evidence")
	}

	v, err := o.Resolve(fs)
	if err != nil {
		return nil, err
	}

	if v.Key == nil {
		return nil, nil
	}

	if v.Mode == ModeChain {
		if err := v.VerifyLeaf(time.Now()); err != nil {
			return nil, fmt.Errorf("error verifying the certificate in %s: %w", o.keyFile, err)
		}
	}

	if v.Mode != ModeSkip {
		if err := check(v.Key); err != nil {
			return nil, fmt.Errorf("error verifying the evidence signature: %w", err)
		}
	}

	return keyutil.PKIXBase64Key(v.Key)
}

// Resolve validates the flags, loads the key, the trust anchors and the CRLs,
// and sets the Mode:
//   - ModeSkip with --skip-verify
//   - ModeChain with --trust-anchors or built-in anchors
//   - ModeKey otherwise
func (o *VerifyOptions) Resolve(fs afero.Fs) (*Verifier, error) {
	if err := o.Valid(); err != nil {
		return nil, err
	}

	v := &Verifier{Mode: ModeKey}

	if o.keyFile != "" {
		data, err := afero.ReadFile(fs, o.keyFile)
		if err != nil {
			return nil, fmt.Errorf("error loading key from %s: %w", o.keyFile, err)
		}

		if cert, cerr := keyutil.CertificateFromBytes(data); cerr == nil {
			v.Leaf = cert
			v.Key = cert.PublicKey
		} else if v.Key, err = keyutil.PublicKeyFromBytes(data); err != nil {
			return nil, fmt.Errorf("error loading key from %s: %w", o.keyFile, err)
		}
	}

	if o.skipVerify {
		v.Mode = ModeSkip

		return v, nil
	}

	anchorFiles := o.anchorFiles
	if slices.Contains(anchorFiles, AnchorsBuiltin) {
		anchorFiles = nil
	}

	if len(anchorFiles) == 0 && !o.cfg.HasBuiltinAnchors {
		return v, nil
	}

	// Without --key the scheme takes the leaf from the evidence, as snp does
	// from the certificate table of a report.
	if o.keyFile != "" && v.Leaf == nil {
		return nil, errors.New(
			"--key has to name a certificate: it is a chain that is verified, and a bare key has none")
	}

	readFile := func(path string) ([]byte, error) { return afero.ReadFile(fs, path) }

	anchors, err := cose.LoadTrustAnchors(readFile, anchorFiles, o.crlFiles)
	if err != nil {
		return nil, err
	}

	v.Mode = ModeChain
	v.Anchors = anchors.Anchors
	v.CRLs = anchors.CRLs

	if o.crlPolicy == crlPolicyPermissive {
		v.CRLPolicy = cose.CRLPolicyPermissive
	}

	return v, nil
}

// VerifyLeaf validates Leaf as RFC 5280 describes. It checks that:
//   - a path leads from Leaf to one of Anchors, never to the OS trust store
//   - every certificate on the path is valid at now
//   - no CRL revokes a certificate on the path
//
// An issuer that no CRL covers fails under the strict policy and is skipped
// under the permissive one. Without CRLs revocation is not checked.
func (o *Verifier) VerifyLeaf(now time.Time) error {
	// crypto/x509 reads a nil pool as the OS trust store
	if len(o.Anchors) == 0 {
		return errors.New("no trust anchors to verify the certificate against")
	}

	roots := x509.NewCertPool()
	for _, anchor := range o.Anchors {
		roots.AddCert(anchor)
	}

	chains, err := o.Leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return fmt.Errorf("error verifying the certificate chain: %w", err)
	}

	// Several anchors can certify one leaf, which gives several chains. As in
	// go-cose, a chain that the CRLs cover in full is accepted. Otherwise a
	// revocation on any chain wins over a chain that only lacks a CRL.
	var revokedErr, otherErr error

	for _, chain := range chains {
		complete, err := o.checkRevocation(chain, now)

		switch {
		case err == nil && complete:
			return nil
		case errors.Is(err, errRevoked):
			revokedErr = err
		case err != nil:
			otherErr = err
		}
	}

	if err := cmp.Or(revokedErr, otherErr); err != nil {
		return fmt.Errorf("error verifying the certificate chain: %w", err)
	}

	return nil
}

// checkRevocation checks every certificate of chain against the CRLs of its
// issuer, as go-cose does for an x5chain. complete is false if the permissive
// policy skipped an issuer without a CRL.
func (o *Verifier) checkRevocation(chain []*x509.Certificate, now time.Time) (complete bool, err error) {
	complete = true

	if len(o.CRLs) == 0 {
		return complete, nil
	}

	for i := 0; i+1 < len(chain); i++ {
		cert := chain[i]

		issuerCRLs := CRLsSignedBy(o.CRLs, chain[i+1])
		if len(issuerCRLs) == 0 {
			if o.CRLPolicy == cose.CRLPolicyPermissive {
				complete = false
				continue
			}

			return false, fmt.Errorf("no CRL covers the issuer of certificate %q", cert.Subject)
		}

		if err := checkAgainstCRLs(cert, issuerCRLs, now); err != nil {
			return false, err
		}
	}

	return complete, nil
}

// CRLsSignedBy returns the CRLs that issuer signed.
func CRLsSignedBy(crls []*x509.RevocationList, issuer *x509.Certificate) []*x509.RevocationList {
	var matched []*x509.RevocationList

	for _, crl := range crls {
		if crl.CheckSignatureFrom(issuer) == nil {
			matched = append(matched, crl)
		}
	}

	return matched
}

func checkAgainstCRLs(cert *x509.Certificate, crls []*x509.RevocationList, now time.Time) error {
	var (
		validityErr error
		usable      bool
	)

	for _, crl := range crls {
		if err := CheckCRLValidity(crl, now); err != nil {
			validityErr = err
			continue
		}

		usable = true

		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return fmt.Errorf("certificate %q %w", cert.Subject, errRevoked)
			}
		}
	}

	if !usable {
		return validityErr
	}

	return nil
}

// CheckCRLValidity checks that a CRL can be relied on at now:
//   - thisUpdate is not in the future
//   - nextUpdate is present, which RFC 5280 section 5.1.2.5 requires of an
//     issuer
//   - nextUpdate is not in the past
func CheckCRLValidity(crl *x509.RevocationList, now time.Time) error {
	issuer := crl.Issuer.String()

	if now.Before(crl.ThisUpdate) {
		return fmt.Errorf("the CRL from %q is not valid yet", issuer)
	}

	if crl.NextUpdate.IsZero() {
		return fmt.Errorf("the CRL from %q has no nextUpdate", issuer)
	}

	if !now.Before(crl.NextUpdate) {
		return fmt.Errorf("the CRL from %q has expired", issuer)
	}

	return nil
}
