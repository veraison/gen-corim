// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package snp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/spf13/afero"
	"github.com/veraison/sev-snp-measure-go/cpuid"
	"github.com/veraison/sev-snp-measure-go/guest"
	"github.com/veraison/sev-snp-measure-go/ovmf"
	"github.com/veraison/sev-snp-measure-go/vmmtypes"
)

// launchConfigSchema is a file of its own so that editors can validate a launch
// configuration with it.
//
//go:embed launch-config.schema.json
var launchConfigSchema []byte

// launchConfigSchemaURI is the $id of the embedded schema. Nothing is fetched
// from it.
const launchConfigSchemaURI = "https://veraison.github.io/gen-corim/schemes/snp/launch-config.schema.json"

var vmmTypes = map[string]vmmtypes.VMMType{
	"qemu": vmmtypes.QEMU,
	"ec2":  vmmtypes.EC2,
}

// launchConfig describes the VM whose launch measurements are computed.
// launch-config.schema.json documents and validates the fields.
type launchConfig struct {
	MaxVCPUs      int    `json:"max-vcpus"`
	CPUModel      string `json:"cpu-model"`
	GuestFeatures string `json:"guest-features"`
	VMMType       string `json:"vmm-type"`
}

// loadLaunchConfig validates the file against the schema and decodes it.
// guest-features and vmm-type default to 0x1 and qemu.
func loadLaunchConfig(fs afero.Fs, path string) (*launchConfig, error) {
	data, err := afero.ReadFile(fs, path)
	if err != nil {
		return nil, fmt.Errorf("error loading launch configuration from %s: %w", path, err)
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("error decoding launch configuration from %s: %w", path, err)
	}

	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(launchConfigSchema))
	if err != nil {
		return nil, fmt.Errorf("error decoding the embedded launch configuration schema: %w", err)
	}

	compiler := jsonschema.NewCompiler()

	if err = compiler.AddResource(launchConfigSchemaURI, schemaDoc); err != nil {
		return nil, fmt.Errorf("error loading the embedded launch configuration schema: %w", err)
	}

	schema, err := compiler.Compile(launchConfigSchemaURI)
	if err != nil {
		return nil, fmt.Errorf("error compiling the embedded launch configuration schema: %w", err)
	}

	if err := schema.Validate(doc); err != nil {
		return nil, fmt.Errorf("error validating launch configuration from %s: %w", path, err)
	}

	config := launchConfig{GuestFeatures: "0x1", VMMType: "qemu"}

	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("error decoding launch configuration from %s: %w", path, err)
	}

	return &config, nil
}

// launchDigests returns the launch measurement of the OVMF image for every vCPU
// count from 1 to MaxVCPUs. kernel, initrd and cmdline describe a direct boot
// and are empty without one.
func launchDigests(config *launchConfig, image, kernel, initrd []byte, cmdline string) ([][]byte, error) {
	guestFeatures, err := strconv.ParseUint(config.GuestFeatures, 0, 64)
	if err != nil {
		return nil, fmt.Errorf("guest-features %q is not a 64-bit hex bitmask", config.GuestFeatures)
	}

	vmmType, ok := vmmTypes[config.VMMType]
	if !ok {
		return nil, fmt.Errorf("unknown vmm-type %q", config.VMMType)
	}

	ovmfObj, err := ovmf.NewFromBytes(image)
	if err != nil {
		return nil, fmt.Errorf("error parsing the OVMF image: %w", err)
	}

	ovmfHash, err := guest.OVMFHash(ovmfObj)
	if err != nil {
		return nil, fmt.Errorf("error hashing the OVMF image: %w", err)
	}

	digests := make([][]byte, 0, config.MaxVCPUs)

	for vcpus := 1; vcpus <= config.MaxVCPUs; vcpus++ {
		digest, err := guest.LaunchDigestFromOVMF(
			ovmfObj, guestFeatures, vcpus, ovmfHash, vmmType, cpuid.QemuCpuModel(config.CPUModel), kernel, initrd, cmdline)
		if err != nil {
			return nil, fmt.Errorf("error computing the launch digest for %d vCPUs: %w", vcpus, err)
		}

		digests = append(digests, digest)
	}

	return digests, nil
}
