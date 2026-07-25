// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package snp

import (
	"bytes"
	"testing"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/gen-corim/scheme/schemetest"
)

const testReport = "../../data/snp/report.bin"

func Test_Generate_golden(t *testing.T) {
	schemetest.Golden(t, New, schemetest.GoldenDir, testReport, "--skip-verify")
}

func Test_environment(t *testing.T) {
	chipID := bytes.Repeat([]byte{0xc1}, 64)

	for _, tv := range []struct {
		name     string
		signer   abi.ReportSigner
		chipID   []byte
		cspID    string
		oid      string
		instance []byte
		err      string
	}{
		{name: "chip", signer: abi.VcekReportSigner, chipID: chipID, oid: ClassIDByChip, instance: chipID},
		{name: "chip with a masked chip ID", signer: abi.VcekReportSigner, chipID: make([]byte, 64), oid: ClassIDByChip},
		{name: "chip with a CSP ID", signer: abi.VcekReportSigner, chipID: chipID, cspID: "acme", err: "--csp-id does not apply"},
		{name: "csp", signer: abi.VlekReportSigner, chipID: chipID, cspID: "acme", oid: ClassIDByCsp, instance: []byte("acme")},
		{name: "csp without a CSP ID", signer: abi.VlekReportSigner, chipID: chipID, oid: ClassIDByCsp},
		{name: "unsigned", signer: abi.NoneReportSigner, err: "invalid signing key: None"},
	} {
		t.Run(tv.name, func(t *testing.T) {
			report := &sevsnp.Report{
				SignerInfo: abi.ComposeSignerInfo(abi.SignerInfo{SigningKey: tv.signer}),
				ChipId:     tv.chipID,
			}

			env, err := environment(report, tv.cspID)
			if tv.err != "" {
				assert.ErrorContains(t, err, tv.err)
				return
			}

			require.NoError(t, err)

			oid, err := env.Class.ClassID.GetOID()
			require.NoError(t, err)
			assert.Equal(t, tv.oid, oid)

			if tv.instance == nil {
				assert.Nil(t, env.Instance)
				return
			}

			require.NotNil(t, env.Instance)
			assert.Equal(t, tv.instance, env.Instance.Bytes())
		})
	}
}
