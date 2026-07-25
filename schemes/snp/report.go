// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package snp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/veraison/corim/comid"
	"github.com/veraison/swid"
)

// Class ids of the two SEV-SNP target environments, from
// draft-deeglaze-amd-sev-snp-corim-profile-02 section 3.1.1.
const (
	ClassIDByChip = "1.3.6.1.4.1.3704.3.1"
	ClassIDByCsp  = "1.3.6.1.4.1.3704.3.2"
)

// environment returns the target environment of the report:
//   - VCEK-signed: ClassIDByChip, with the chip ID as instance unless
//     MASK_CHIP_KEY zeroed it
//   - VLEK-signed: ClassIDByCsp, with cspID as instance if given
//
// cspID with a VCEK-signed report is an error, and so is an unsigned report.
func environment(report *sevsnp.Report, cspID string) (*comid.Environment, error) {
	var env comid.Environment

	signerInfo, err := abi.ParseSignerInfo(report.GetSignerInfo())
	if err != nil {
		return nil, fmt.Errorf("error parsing the signer info: %w", err)
	}

	switch signerInfo.SigningKey {
	case abi.VcekReportSigner:
		if cspID != "" {
			return nil, errors.New(
				"--csp-id does not apply to a report signed by a chip: it names the environment of a " +
					"report signed by a cloud service provider's VLEK")
		}

		env.Class = comid.NewClassOID(ClassIDByChip)

		if !isAllZeros(report.GetChipId()) {
			instance, err := comid.NewBytesInstance(report.GetChipId())
			if err != nil {
				return nil, fmt.Errorf("error creating the chip ID: %w", err)
			}

			env.Instance = instance
		}
	case abi.VlekReportSigner:
		env.Class = comid.NewClassOID(ClassIDByCsp)

		if cspID != "" {
			instance, err := comid.NewBytesInstance([]byte(cspID))
			if err != nil {
				return nil, fmt.Errorf("error creating the CSP ID: %w", err)
			}

			env.Instance = instance
		}
	default:
		// ParseSignerInfo rejects the reserved values, which leaves "none"
		return nil, fmt.Errorf("invalid signing key: %s", signerInfo.SigningKey)
	}

	return &env, nil
}

// measurements returns the report fields as the measurements of
// draft-deeglaze-amd-sev-snp-corim-profile-02 section 3.1.2.1, keyed by MKey.
// launchMeasurement is the value of MKey 641.
func measurements(report *sevsnp.Report, launchMeasurement []byte) *comid.Measurements {
	ms := comid.NewMeasurements()
	mkey := comid.MustNewUintMeasurement

	raw := func(key uint, value []byte) { ms.Add(mkey(key).SetRawValueBytes(value, nil)) }
	// a field that is all zeros was not set and is left out
	rawIfSet := func(key uint, value []byte) {
		if !isAllZeros(value) {
			raw(key, value)
		}
	}
	svn := func(key uint, tcb uint64) { ms.Add(mkey(key).SetSVN(tcb)) }
	semver := func(key uint, major, minor, build uint32) {
		ms.Add(mkey(key).SetVersion(fmt.Sprintf("%d.%d.%d", major, minor, build), swid.VersionSchemeSemVer))
	}

	ms.Add(mkey(uint(0)).SetVersion(strconv.Itoa(int(report.GetVersion())), swid.VersionSchemeDecimal)) // VERSION
	ms.Add(mkey(uint(1)).SetMinSVN(uint64(report.GetGuestSvn())))                                       // GUEST_SVN
	raw(2, binary.BigEndian.AppendUint64(nil, report.GetPolicy()))                                      // POLICY
	raw(3, report.GetFamilyId())                                                                        // FAMILY_ID
	raw(4, report.GetImageId())                                                                         // IMAGE_ID
	raw(5, binary.BigEndian.AppendUint32(nil, report.GetVmpl()))                                        // VMPL
	svn(6, report.GetCurrentTcb())                                                                      // CURRENT_TCB
	raw(7, binary.BigEndian.AppendUint64(nil, report.GetPlatformInfo()))                                // PLATFORM

	rawIfSet(640, report.GetReportData())                              // REPORT_DATA
	ms.Add(mkey(uint(641)).AddDigest(comid.Sha384, launchMeasurement)) // MEASUREMENT
	rawIfSet(642, report.GetHostData())                                // HOST_DATA
	rawIfSet(643, report.GetIdKeyDigest())                             // ID_KEY_DIGEST
	rawIfSet(644, report.GetAuthorKeyDigest())                         // AUTHOR_KEY_DIGEST
	rawIfSet(645, report.GetReportId())                                // REPORT_ID
	rawIfSet(646, report.GetReportIdMa())                              // REPORT_ID_MA
	svn(647, report.GetReportedTcb())                                  // REPORTED_TCB

	if report.GetVersion() >= abi.ReportVersion3 {
		family, model, stepping := abi.FmsFromCpuid1Eax(report.GetCpuid1EaxFms())

		raw(648, []byte{family})   // CPU_FAM_ID
		raw(649, []byte{model})    // CPU_MOD_ID
		raw(650, []byte{stepping}) // CPUID_STEP
	}

	rawIfSet(3328, report.GetChipId())                                                               // CHIP_ID
	svn(3329, report.GetCommittedTcb())                                                              // COMMITTED_TCB
	semver(3330, report.GetCurrentMajor(), report.GetCurrentMinor(), report.GetCurrentBuild())       // CURRENT_VERSION
	semver(3936, report.GetCommittedMajor(), report.GetCommittedMinor(), report.GetCommittedBuild()) // COMMITTED_VERSION
	svn(3968, report.GetLaunchTcb())                                                                 // LAUNCH_TCB

	return ms
}

func isAllZeros(buf []byte) bool {
	return bytes.Equal(buf, make([]byte, len(buf)))
}
