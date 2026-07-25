// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package snp

import (
	"encoding/hex"
	"os"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/gen-corim/scheme/schemetest"
)

const (
	testOVMF         = "../../data/snp/OVMF_CODE.cc.fd"
	testLaunchConfig = "../../data/snp/launch-config.json"

	// Unlike testOVMF, this firmware carries an SNP_KERNEL_HASHES section and
	// so can measure a directly booted kernel.
	testDirectBootOVMF   = "../../data/snp/ovmf-amdsev-suffix.bin"
	testDirectBootConfig = "../../data/snp/launch-config-amdsev.json"
	testEmptyKernel      = "../../data/snp/empty-kernel.img"
	testCmdline          = "console=ttyS0 loglevel=7"
)

func Test_Generate_synthesized_golden(t *testing.T) {
	schemetest.Golden(t, New, schemetest.GoldenDir+"/synthesized", testReport,
		"--skip-verify", "--ovmf="+testOVMF, "--launch-config="+testLaunchConfig)
}

// The digests are the ones sev-snp-measure.py produces for the same inputs,
// taken from guest/guest_test.go of sev-snp-measure-go.
func Test_launch_measurements_match_the_reference_implementation(t *testing.T) {
	t.Run("direct boot", func(t *testing.T) {
		o := &Scheme{
			ovmfFile:       testDirectBootOVMF,
			launchConfFile: testDirectBootConfig,
			kernelFile:     testEmptyKernel,
			initrdFile:     testEmptyKernel,
			cmdline:        testCmdline,
		}

		digests, err := o.launchMeasurements(afero.NewOsFs(), nil)
		require.NoError(t, err)
		require.Len(t, digests, 1)

		assert.Equal(t,
			"6d287813eb5222d770f75005c664e34c204f385ce832cc2ce7d0d6f354454362f390ef83a92046c042e706363b4b08fa",
			hex.EncodeToString(digests[0]))
	})

	t.Run("guest features, one digest per vCPU count", func(t *testing.T) {
		config := &launchConfig{MaxVCPUs: 4, CPUModel: "EPYC-v4", GuestFeatures: "0x21", VMMType: "qemu"}

		image, err := os.ReadFile(testDirectBootOVMF)
		require.NoError(t, err)

		digests, err := launchDigests(config, image, []byte{}, []byte{}, "")
		require.NoError(t, err)
		require.Len(t, digests, 4)

		assert.Equal(t,
			"4953b1fb416fa874980e8442b3706d345926d5f38879134e00813c5d7abcbe78eafe7b422907be0b4698e2414a631942",
			hex.EncodeToString(digests[3]))

		config.VMMType = "ec2"

		ec2, err := launchDigests(config, image, []byte{}, []byte{}, "")
		require.NoError(t, err)
		assert.NotEqual(t, digests, ec2)
	})
}

func Test_loadLaunchConfig(t *testing.T) {
	for _, tv := range []struct {
		name     string
		contents string
		err      string
	}{
		{name: "defaults", contents: `{"max-vcpus": 4, "cpu-model": "EPYC-v4"}`},
		{
			name:     "misspelled field",
			contents: `{"maxvcpus": 4, "max-vcpus": 4, "cpu-model": "EPYC-v4"}`,
			err:      "additional properties 'maxvcpus' not allowed",
		},
		{name: "no vCPUs", contents: `{"max-vcpus": 0, "cpu-model": "EPYC-v4"}`, err: "minimum: got 0, want 1"},
		{
			name:     "guest features in decimal",
			contents: `{"max-vcpus": 4, "cpu-model": "EPYC-v4", "guest-features": "33"}`,
			err:      "does not match pattern",
		},
		{
			name:     "unknown vmm type",
			contents: `{"max-vcpus": 4, "cpu-model": "EPYC-v4", "vmm-type": "cloud-hypervisor"}`,
			err:      "value must be one of 'qemu', 'ec2'",
		},
	} {
		t.Run(tv.name, func(t *testing.T) {
			fs := afero.NewMemMapFs()
			require.NoError(t, afero.WriteFile(fs, "launch.json", []byte(tv.contents), 0600))

			config, err := loadLaunchConfig(fs, "launch.json")
			if tv.err != "" {
				assert.ErrorContains(t, err, tv.err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, &launchConfig{MaxVCPUs: 4, CPUModel: "EPYC-v4", GuestFeatures: "0x1", VMMType: "qemu"}, config)
		})
	}
}

func Test_Generate_launch_flag_combinations(t *testing.T) {
	computed := []string{"--ovmf=" + testOVMF, "--launch-config=" + testLaunchConfig}

	for _, tv := range []struct {
		name  string
		flags []string
		err   string
	}{
		{name: "ovmf alone", flags: []string{"--ovmf=" + testOVMF}, err: "--ovmf and --launch-config must be used together"},
		{
			name:  "launch config alone",
			flags: []string{"--launch-config=" + testLaunchConfig},
			err:   "--ovmf and --launch-config must be used together",
		},
		{
			name:  "kernel without a computed measurement",
			flags: []string{"--kernel=" + testEmptyKernel},
			err:   "so they need --ovmf and --launch-config",
		},
		{name: "initrd without a kernel", flags: append(computed, "--initrd="+testEmptyKernel), err: "so they need --kernel"},
		{name: "command line without a kernel", flags: append(computed, "--append="+testCmdline), err: "so they need --kernel"},
	} {
		t.Run(tv.name, func(t *testing.T) {
			_, err := schemetest.Generate(t, New, testReport, append([]string{"--skip-verify"}, tv.flags...)...)
			assert.ErrorContains(t, err, tv.err)
		})
	}
}
