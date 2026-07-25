// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package generator

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/gen-corim/scheme"
)

func Test_New_rejects_invalid_templates(t *testing.T) {
	for _, tv := range []struct {
		template, content, expected string
	}{
		{CorimTemplateName, `{"corim-id": "acme-corim"}`, `must not set "corim-id": ids are generated`},
		{CorimTemplateName, `{"profile": "http://example.com/p"}`, `must not set "profile": the profile comes from the evidence`},
		{CorimTemplateName, `{"profiles": ["http://example.com/p"]}`, `must not set "profiles": the profile comes from the evidence`},
		{ComidTemplateName, `{"tag-identity": {"id": "acme-tag"}}`, `must not set "tag-identity.id": ids are generated`},
		{CorimTemplateName, `null`, "must be a JSON object"},
		{ComidTemplateName, `[]`, "must be a JSON object"},
		{CorimTemplateName, `{`, "error decoding template"},
	} {
		t.Run(tv.content, func(t *testing.T) {
			fs := testFs(t)
			require.NoError(t, afero.WriteFile(fs, "templates/"+tv.template, []byte(tv.content), 0644))

			_, err := New(fs, testOptions(), "test")
			assert.ErrorContains(t, err, "templates/"+tv.template)
			assert.ErrorContains(t, err, tv.expected)
		})
	}
}

func Test_NewComid_applies_the_template_but_its_triples(t *testing.T) {
	fs := testFs(t)
	require.NoError(t, afero.WriteFile(fs, "templates/"+ComidTemplateName,
		[]byte(`{"lang": "en-GB", "triples": {"reference-values": "not from the evidence"}}`), 0644))

	g, err := New(fs, testOptions(), "test")
	require.NoError(t, err)

	m, err := g.NewComid(testProfile)
	require.NoError(t, err)

	require.NotNil(t, m.Language)
	assert.Equal(t, "en-GB", *m.Language)
	assert.Nil(t, m.Triples.ReferenceValues)
}

func Test_Write_ids_are_random_and_prefixed(t *testing.T) {
	// a prefix that would parse back as a bare UUID
	const prefix = "urn:uuid:"

	fs := testFs(t)
	seen := make(map[string]bool)

	for _, dir := range []string{"first", "second"} {
		opts := testOptions()
		opts.OutputDir = dir
		opts.IDPrefix = prefix

		paths, err := writeTestRun(t, fs, opts, "platform", "realm")
		require.NoError(t, err)

		for _, id := range writtenIDs(t, fs, paths) {
			assert.False(t, seen[id], "duplicate id %s", id)
			seen[id] = true

			suffix, ok := strings.CutPrefix(id, prefix)
			require.True(t, ok, "id %s lacks the prefix", id)

			_, err := uuid.Parse(suffix)
			assert.NoError(t, err)
		}
	}
}

func Test_Write_seed_reproduces_the_output(t *testing.T) {
	fs := testFs(t)

	run := func(seed, dir string) ([]string, []byte) {
		opts := testOptions()
		opts.Seed = seed
		opts.OutputDir = dir

		paths, err := writeTestRun(t, fs, opts, "platform", "realm")
		require.NoError(t, err)

		var written []byte

		for _, path := range paths {
			data, err := afero.ReadFile(fs, path)
			require.NoError(t, err)

			written = append(written, data...)
		}

		return writtenIDs(t, fs, paths), written
	}

	ids, first := run("seed", "first")
	_, second := run("seed", "second")
	assert.Equal(t, first, second)

	// two CoRIMs of one profile and three CoMIDs, each with an id of its own
	unique := make(map[string]bool)
	for _, id := range ids {
		unique[id] = true
	}

	assert.Len(t, ids, 5)
	assert.Len(t, unique, 5)

	otherIDs, _ := run("other seed", "other")
	for _, id := range otherIDs {
		assert.NotContains(t, ids, id)
	}
}

func Test_Write_output_paths(t *testing.T) {
	for _, tv := range []struct {
		name      string
		format    string
		corimFile string
		labels    []string
		expected  []string
		err       string
	}{
		{name: "one", format: FormatCBOR, labels: []string{""}, expected: []string{"out/test-endorsements.cbor"}},
		{name: "json", format: FormatJSON, labels: []string{""}, expected: []string{"out/test-endorsements.json"}},
		{
			name: "labelled", format: FormatCBOR, labels: []string{"platform", "realm"},
			expected: []string{"out/test-platform-endorsements.cbor", "out/test-realm-endorsements.cbor"},
		},
		{
			name: "corim-file", format: FormatCBOR, corimFile: "else/where.cbor", labels: []string{"platform"},
			expected: []string{"else/where.cbor"},
		},
		{
			name: "corim-file for several", format: FormatCBOR, corimFile: "else/where.cbor", labels: []string{"platform", "realm"},
			err: "--corim-file cannot be used when 2 CoRIMs are generated; use --output-dir",
		},
	} {
		t.Run(tv.name, func(t *testing.T) {
			fs := testFs(t)

			opts := testOptions()
			opts.Format = tv.format
			opts.CorimFile = tv.corimFile

			paths, err := writeTestRun(t, fs, opts, tv.labels...)
			if tv.err != "" {
				assert.EqualError(t, err, tv.err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tv.expected, paths)

			for _, path := range paths {
				exists, err := afero.Exists(fs, path)
				require.NoError(t, err)
				assert.True(t, exists, path)
			}
		})
	}
}

// ToJSON does not validate, so the generator has to.
func Test_Write_validates_a_json_corim(t *testing.T) {
	fs := testFs(t)
	require.NoError(t, afero.WriteFile(fs, "templates/"+CorimTemplateName,
		[]byte(`{"validity": {"not-before": "2030-01-01T00:00:00Z", "not-after": "2020-01-01T00:00:00Z"}}`), 0644))

	opts := testOptions()
	opts.Format = FormatJSON

	_, err := writeTestRun(t, fs, opts, "")
	assert.ErrorContains(t, err, "invalid not-before / not-after")
}

func Test_Write_rejects_an_empty_run(t *testing.T) {
	g, err := New(testFs(t), testOptions(), "test")
	require.NoError(t, err)

	_, err = g.Write(nil)
	assert.EqualError(t, err, "no CoRIM to write")

	_, err = g.Write([]scheme.Payload{{Profile: testProfile}})
	assert.EqualError(t, err, `no CoMID in the "http://example.com/test-profile" payload`)
}
