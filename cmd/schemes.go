// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"github.com/veraison/gen-corim/scheme"
	"github.com/veraison/gen-corim/schemes/cca"
	"github.com/veraison/gen-corim/schemes/psa"
	"github.com/veraison/gen-corim/schemes/snp"
)

// DefaultSchemes lists the supported attestation schemes.
var DefaultSchemes = []scheme.Factory{
	psa.New,
	cca.New,
	snp.New,
}
