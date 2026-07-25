// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package snp generates AMD SEV-SNP reference values
// (draft-deeglaze-amd-sev-snp-corim-profile-02) from an attestation report.
package snp

import (
	"errors"
	"fmt"

	"github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/spf13/afero"
	"github.com/spf13/pflag"
	"github.com/veraison/corim/comid"
	"github.com/veraison/gen-corim/scheme"
)

// ProfileURI is the profile of draft-deeglaze-amd-sev-snp-corim-profile. The tag
// is that of the editor's copy. The published draft-02 still says 2024.
//
//	https://github.com/deeglaze/draft-deeglaze-amd-sev-snp-corim-profile
const ProfileURI = "tag:amd.com,2025:snp-corim-profile"

// Scheme generates reference values from a SEV-SNP attestation report.
type Scheme struct {
	scheme.VerifyOptions
	ovmfFile       string
	launchConfFile string
	kernelFile     string
	initrdFile     string
	cmdline        string
	cspID          string
}

// New returns a SEV-SNP scheme with its own flag state.
func New() scheme.Scheme {
	return &Scheme{
		VerifyOptions: scheme.NewVerifyOptions(scheme.VerifyConfig{
			KeyUsage:          "VCEK or VLEK certificate, in PEM or DER format, used to verify the report",
			HasBuiltinAnchors: true,
		}),
	}
}

func (o *Scheme) Use() string { return "snp <report-file>" }

func (o *Scheme) Short() string {
	return "generate SEV-SNP reference values from an attestation report"
}

func (o *Scheme) Long() string {
	return `Generate AMD SEV-SNP reference values from an attestation report.

There are two ways to describe the launch measurement of the confidential VMs
the reference values apply to.

Given --ovmf and --launch-config, the launch measurement is computed from the
firmware image, once for every vCPU count from 1 up to the max-vcpus of the
launch configuration, and one CoMID is generated per count. This describes VMs
that have not been launched yet.

	gen-corim snp report.bin --key=vcek.pem --launch-config=launch.json \
		--ovmf=OVMF_CODE.fd --template-dir=templates

The launch configuration names the vCPU count and CPU model of the VM, and may
name the guest features - a hex bitmask - and the virtual machine monitor it is
launched with; they default to 0x1 and qemu. All take part in the measurement.
Its format is described by schemes/snp/launch-config.schema.json, which every
configuration is checked against.

	{
		"max-vcpus": 4,
		"cpu-model": "EPYC-Milan-v2",
		"guest-features": "0x21",
		"vmm-type": "qemu"
	}

Given neither, the launch measurement is taken from the report as it stands and
a single CoMID is generated. The report's own measurement already binds the
vCPU count, CPU model and firmware of the machine that produced it, so no
launch configuration is accepted in this mode.

	gen-corim snp report.bin --key=vcek.pem --template-dir=templates

The report signature is checked against the VCEK or VLEK certificate given with
--key, unless --skip-verify is used. An extended report carries its own
certificate table, and where it does the certificate is taken from there and
--key may be left out.

That certificate is itself verified against AMD's trust anchors, which
gen-corim carries for Milan, Genoa and Turin, so a certificate that is not a
KDS-issued endorsement key of a currently valid chain is rejected. Newer
product lines need their chain supplying with --trust-anchors, in the format
the AMD key distribution service publishes it:

	gen-corim snp report.bin --key=vcek.pem --trust-anchors=cert_chain.pem \
		--template-dir=templates

Revocation is not checked unless --crl names a list, which has to be signed by
the AMD root key of the product line.

gen-corim makes no network calls, so none of these is ever fetched for you.
snpguest retrieves all three for a given report, taking the chip ID and TCB
version to ask for from the report itself:

	snpguest fetch vcek pem ./certs report.bin
	snpguest fetch ca   pem ./certs -r report.bin
	snpguest fetch crl  pem ./certs -r report.bin
`
}

func (o *Scheme) AddFlags(flags *pflag.FlagSet) {
	o.VerifyOptions.AddFlags(flags)
	flags.StringVar(&o.ovmfFile, "ovmf", "",
		"OVMF firmware image the VM boots, used to compute its launch measurement")
	flags.StringVarP(&o.launchConfFile, "launch-config", "l", "",
		"JSON file describing the VM the launch measurement is computed for")
	flags.StringVar(&o.kernelFile, "kernel", "",
		"kernel the VM is booted with directly, if any")
	flags.StringVar(&o.initrdFile, "initrd", "",
		"initrd the VM is booted with, if any")
	flags.StringVar(&o.cmdline, "append", "",
		"kernel command line the VM is booted with, if any")
	flags.StringVar(&o.cspID, "csp-id", "",
		"identifier of the cloud service provider, for reports signed by a CSP")
}

// Generate decodes the report, verifies it and returns one CoMID per launch
// measurement.
func (o *Scheme) Generate(fs afero.Fs, b scheme.ComidBuilder, reportFile string) ([]scheme.Payload, error) {
	if err := o.validFlags(); err != nil {
		return nil, err
	}

	v, err := o.Resolve(fs)
	if err != nil {
		return nil, err
	}

	raw, err := afero.ReadFile(fs, reportFile)
	if err != nil {
		return nil, fmt.Errorf("error loading report from %s: %w", reportFile, err)
	}

	report, chain, err := decodeReport(raw)
	if err != nil {
		return nil, fmt.Errorf("error decoding report from %s: %w", reportFile, err)
	}

	if v.Mode != scheme.ModeSkip {
		if err = verifyReport(v, report, chain); err != nil {
			return nil, fmt.Errorf("error verifying report from %s: %w", reportFile, err)
		}
	}

	launchMeasurements, err := o.launchMeasurements(fs, report)
	if err != nil {
		return nil, err
	}

	env, err := environment(report, o.cspID)
	if err != nil {
		return nil, err
	}

	comids := make([]*comid.Comid, 0, len(launchMeasurements))

	for _, launchMeasurement := range launchMeasurements {
		m, err := b.NewComid(ProfileURI)
		if err != nil {
			return nil, err
		}

		if m.AddReferenceValue(&comid.ValueTriple{
			Environment:  *env,
			Measurements: *measurements(report, launchMeasurement),
		}) == nil {
			return nil, errors.New("error adding the reference value")
		}

		if err := m.Valid(); err != nil {
			return nil, fmt.Errorf("error validating the generated CoMID: %w", err)
		}

		comids = append(comids, m)
	}

	return []scheme.Payload{{Profile: ProfileURI, Comids: comids}}, nil
}

// validFlags checks that:
//   - --ovmf and --launch-config are given together
//   - --kernel, --initrd and --append come with --ovmf
//   - --initrd and --append come with --kernel
func (o *Scheme) validFlags() error {
	if (o.ovmfFile == "") != (o.launchConfFile == "") {
		return errors.New(
			"--ovmf and --launch-config must be used together: supply both to compute launch " +
				"measurements, or neither to use the one in the report")
	}

	if o.ovmfFile == "" && (o.kernelFile != "" || o.initrdFile != "" || o.cmdline != "") {
		return errors.New(
			"--kernel, --initrd and --append only apply when a launch measurement is computed, " +
				"so they need --ovmf and --launch-config")
	}

	// sev-snp-measure-go silently leaves both out of the measurement if
	// there is no kernel
	if o.kernelFile == "" && (o.initrdFile != "" || o.cmdline != "") {
		return errors.New(
			"--initrd and --append are only measured alongside a directly booted kernel, so they need --kernel")
	}

	return nil
}

// launchMeasurements returns the value of MKey 641 for each CoMID. That is the
// report's own, or with --ovmf one per vCPU count.
func (o *Scheme) launchMeasurements(fs afero.Fs, report *sevsnp.Report) ([][]byte, error) {
	if o.ovmfFile == "" {
		return [][]byte{report.GetMeasurement()}, nil
	}

	config, err := loadLaunchConfig(fs, o.launchConfFile)
	if err != nil {
		return nil, err
	}

	image, err := afero.ReadFile(fs, o.ovmfFile)
	if err != nil {
		return nil, fmt.Errorf("error loading OVMF from %s: %w", o.ovmfFile, err)
	}

	var kernel, initrd []byte

	if o.kernelFile != "" {
		if kernel, err = afero.ReadFile(fs, o.kernelFile); err != nil {
			return nil, fmt.Errorf("error loading kernel from %s: %w", o.kernelFile, err)
		}
	}

	if o.initrdFile != "" {
		if initrd, err = afero.ReadFile(fs, o.initrdFile); err != nil {
			return nil, fmt.Errorf("error loading initrd from %s: %w", o.initrdFile, err)
		}
	}

	digests, err := launchDigests(config, image, kernel, initrd, o.cmdline)
	if err != nil {
		return nil, fmt.Errorf("error measuring %s: %w", o.ovmfFile, err)
	}

	return digests, nil
}
