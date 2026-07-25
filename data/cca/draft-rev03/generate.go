//go:build ignore

// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command generate mints cca_token_optional.cbor from cca_token.cbor in this
// directory. Run it from the root of the repository:
//
//	go run data/cca/draft-rev03/generate.go
//
// No published CCA token carries the optional platform claims gen-corim emits -
// the manufacturing configuration and the TBB RoTPK - so they are added to the
// draft token and the result re-signed: the platform token with
// keys/es256-priv.json, so that --key=keys/es256-pub.json verifies it, and the
// realm token with a RAK minted here, which the platform nonce is rebound to.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"log"
	"os"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/veraison/ccatoken"
	ccaplatform "github.com/veraison/ccatoken/platform"
	cose "github.com/veraison/go-cose"
)

const (
	dir        = "data/cca/draft-rev03/"
	platformSK = "data/keys/es256-priv.json"
)

var manufacturingConfig = []byte{0x01, 0x02, 0x03}

var tbbRoTPK = []struct {
	name  string
	index int32
	hash  byte
}{
	{"CM", 0, 0x07},
	{"DM", 3, 0x08},
}

func main() {
	token, err := os.ReadFile(dir + "cca_token.cbor")
	if err != nil {
		log.Fatal(err)
	}

	evidence, err := ccatoken.DecodeAndValidateEvidenceFromCBOR(token)
	if err != nil {
		log.Fatal(err)
	}

	if err = evidence.PlatformClaims.SetManufacturingConfig(manufacturingConfig); err != nil {
		log.Fatal(err)
	}

	if err = evidence.PlatformClaims.SetTBBRoTPK(tbbRoTPKItems()); err != nil {
		log.Fatal(err)
	}

	rak, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	rakCOSE, err := cose.NewKeyFromPublic(&rak.PublicKey)
	if err != nil {
		log.Fatal(err)
	}

	rakPub, err := rakCOSE.MarshalCBOR()
	if err != nil {
		log.Fatal(err)
	}

	if err = evidence.RealmClaims.SetPubKey(rakPub); err != nil {
		log.Fatal(err)
	}

	// the draft token names sha-256 as its RAK hash algorithm
	binder := sha256.Sum256(rakPub)
	if err = evidence.PlatformClaims.SetNonce(binder[:]); err != nil {
		log.Fatal(err)
	}

	platformSigner, err := cose.NewSigner(cose.AlgorithmES256, loadPrivateKey(platformSK))
	if err != nil {
		log.Fatal(err)
	}

	realmSigner, err := cose.NewSigner(cose.AlgorithmES384, rak)
	if err != nil {
		log.Fatal(err)
	}

	out, err := evidence.ValidateAndSign(platformSigner, realmSigner)
	if err != nil {
		log.Fatal(err)
	}

	if err = os.WriteFile(dir+"cca_token_optional.cbor", out, 0644); err != nil {
		log.Fatal(err)
	}
}

func tbbRoTPKItems() ccaplatform.TBBRoTPKItems {
	items := make(ccaplatform.TBBRoTPKItems, 0, len(tbbRoTPK))

	for _, v := range tbbRoTPK {
		var item ccaplatform.TBBRoTPKItem

		if err := item.SetName(v.name); err != nil {
			log.Fatal(err)
		}

		if err := item.SetIndex(v.index); err != nil {
			log.Fatal(err)
		}

		if err := item.SetHash(bytes.Repeat([]byte{v.hash}, sha256.Size)); err != nil {
			log.Fatal(err)
		}

		items = append(items, &item)
	}

	return items
}

func loadPrivateKey(path string) crypto.Signer {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}

	key, err := jwk.ParseKey(data)
	if err != nil {
		log.Fatal(err)
	}

	var sk ecdsa.PrivateKey
	if err = key.Raw(&sk); err != nil {
		log.Fatal(err)
	}

	return &sk
}
