// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package scheme

import (
	"fmt"
	"strings"

	"github.com/veraison/corim/comid"
)

var digestAlgorithmForLength = map[int]int{
	32: comid.Sha256,
	48: comid.Sha384,
	64: comid.Sha512,
}

// DigestAlgorithm returns the CoRIM hash algorithm id of a measurement value.
// name is the algorithm the token states and may be empty.
//   - With a name, the value must have the digest length of that algorithm. A
//     mismatch is an error.
//   - Without a name the length decides: 32 bytes is SHA-256, 48 SHA-384 and 64
//     SHA-512.
func DigestAlgorithm(value []byte, name string) (int, error) {
	byLength, ok := digestAlgorithmForLength[len(value)]
	if !ok {
		return 0, fmt.Errorf(
			"cannot determine the hash algorithm of a %d byte measurement value", len(value))
	}

	if name == "" {
		return byLength, nil
	}

	algID := comid.DigestAlgorithmFromString(normalizeAlgorithmName(name)).Int()
	if algID == 0 {
		return 0, fmt.Errorf("unknown hash algorithm %q", name)
	}

	// Valid checks the length of the value against the algorithm
	if err := comid.NewDigest(comid.IntDigestAlgorithm(algID), value).Valid(); err != nil {
		return 0, fmt.Errorf(
			"the token names hash algorithm %q for a measurement value of %d bytes: %w",
			name, len(value), err)
	}

	return algID, nil
}

// normalizeAlgorithmName maps the spellings tokens use, such as "SHA256" in the
// TF-M vectors, onto the names of the Named Information Hash Algorithm Registry
// (RFC 6920), such as "sha-256".
func normalizeAlgorithmName(name string) string {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "_", "-")

	// "sha256" -> "sha-256", leaving "sha-256" and "sha3-256" alone
	if rest, ok := strings.CutPrefix(normalized, "sha"); ok {
		if !strings.HasPrefix(rest, "-") && !strings.HasPrefix(rest, "3-") {
			normalized = "sha-" + rest
		}
	}

	return normalized
}
