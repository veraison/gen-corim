// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package scheme defines what an attestation scheme implements and the logic
// schemes share.
package scheme

import (
	"github.com/spf13/afero"
	"github.com/spf13/pflag"
	"github.com/veraison/corim/comid"
)

// Payload is the CoMIDs of one CoRIM. Label goes into the output file name and
// tells apart the payloads of a scheme that returns several.
type Payload struct {
	Profile string
	Label   string
	Comids  []*comid.Comid
}

// ComidBuilder returns CoMIDs that carry the template metadata and the
// extensions of the profile.
type ComidBuilder interface {
	NewComid(profileURI string) (*comid.Comid, error)
}

// Scheme turns the evidence of one attestation scheme into CoRIM payloads. Each
// implementation becomes a sub-command that takes the evidence file as its only
// argument.
type Scheme interface {
	// Use is the cobra usage line, e.g. "psa <token-file>". Its first word is
	// the sub-command name.
	Use() string
	Short() string
	Long() string
	// AddFlags binds the scheme's flags to the receiver, never to package-level
	// variables.
	AddFlags(flags *pflag.FlagSet)
	// Generate reads the evidence file and returns its payloads. CoMIDs must
	// come from b.
	Generate(fs afero.Fs, b ComidBuilder, evidenceFile string) ([]Payload, error)
}

// Factory returns a new Scheme with its own flag state.
type Factory func() Scheme
