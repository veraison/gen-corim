// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package generator

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/afero"
)

// Names of the template files expected in the template directory.
const (
	CorimTemplateName = "corim-template.json"
	ComidTemplateName = "comid-template.json"
	MetaTemplateName  = "meta-template.json"
)

type templates struct {
	corim []byte
	comid []byte
	meta  []byte
}

// The meta template is only required, and only read, when the CoRIM is signed.
func loadTemplates(fs afero.Fs, dir string, needMeta bool) (*templates, error) {
	var (
		t   templates
		err error
	)

	if t.corim, err = readTemplate(fs, dir, CorimTemplateName); err != nil {
		return nil, err
	}

	if t.comid, err = readTemplate(fs, dir, ComidTemplateName); err != nil {
		return nil, err
	}

	if needMeta {
		if t.meta, err = readTemplate(fs, dir, MetaTemplateName); err != nil {
			return nil, err
		}
	}

	return &t, nil
}

// comidMetadata returns the CoMID template with empty triples and a tag
// identity, both of which the corim library requires to decode it.
func comidMetadata(template []byte) ([]byte, error) {
	var fields map[string]json.RawMessage

	if err := json.Unmarshal(template, &fields); err != nil {
		return nil, err
	}

	fields["triples"] = json.RawMessage(`{}`)

	if _, ok := fields["tag-identity"]; !ok {
		fields["tag-identity"] = json.RawMessage(`{}`)
	}

	return json.Marshal(fields)
}

// corimMetadata returns the CoRIM template with a placeholder corim-id, which
// the corim library requires to decode it.
func corimMetadata(template []byte) ([]byte, error) {
	var fields map[string]json.RawMessage

	if err := json.Unmarshal(template, &fields); err != nil {
		return nil, err
	}

	fields["corim-id"] = json.RawMessage(`"generated"`)

	return json.Marshal(fields)
}

// A forbiddenField is a template field that the generator sets itself. key is
// dotted for a nested field.
type forbiddenField struct {
	key    string
	reason string
}

const (
	generatedID         = "ids are generated (see --seed and --id-prefix)"
	profileFromEvidence = "the profile comes from the evidence"
)

var forbiddenFields = map[string][]forbiddenField{
	CorimTemplateName: {
		{"corim-id", generatedID},
		// "profiles" is the corim v1 spelling
		{"profile", profileFromEvidence},
		{"profiles", profileFromEvidence},
	},
	ComidTemplateName: {{"tag-identity.id", generatedID}},
}

// readTemplate reads a template and checks that:
//   - it is a JSON object
//   - it sets none of the forbiddenFields
func readTemplate(fs afero.Fs, dir, name string) ([]byte, error) {
	path := filepath.Join(dir, name)

	data, err := afero.ReadFile(fs, path)
	if err != nil {
		return nil, fmt.Errorf("error loading template %s: %w", path, err)
	}

	var fields map[string]json.RawMessage

	if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
		var syntaxErr *json.SyntaxError
		if errors.As(err, &syntaxErr) {
			return nil, fmt.Errorf("error decoding template %s: %w", path, err)
		}

		return nil, fmt.Errorf("template %s must be a JSON object", path)
	}

	for _, field := range forbiddenFields[name] {
		if hasField(fields, field.key) {
			return nil, fmt.Errorf("template %s must not set %q: %s, so remove the field",
				path, field.key, field.reason)
		}
	}

	return data, nil
}

func hasField(fields map[string]json.RawMessage, key string) bool {
	head, rest, nested := strings.Cut(key, ".")

	value, ok := fields[head]
	if !ok || !nested {
		return ok
	}

	var inner map[string]json.RawMessage

	return json.Unmarshal(value, &inner) == nil && hasField(inner, rest)
}
