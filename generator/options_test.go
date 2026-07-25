// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package generator

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_Options_Valid(t *testing.T) {
	assert.NoError(t, testOptions().Valid())
	assert.EqualError(t, (&Options{Format: FormatCBOR}).Valid(), "template directory not specified")
	assert.EqualError(t, (&Options{TemplateDir: "templates", Format: "diag"}).Valid(),
		`unsupported format "diag", want "cbor" or "json"`)
}
