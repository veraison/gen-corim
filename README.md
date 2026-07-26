# gen-corim

Generate [CoRIM](https://datatracker.ietf.org/doc/draft-ietf-rats-corim/) endorsements from
attestation evidence.

`gen-corim` reads an attestation token or platform report, extracts the reference values and
attestation verification keys it carries, and emits a CoRIM conforming to the relevant profile.

Coming from gen-corim v1 or from `go-gen-ref`? See [MIGRATION.md](MIGRATION.md).

## Usage

```sh
go install github.com/veraison/gen-corim@latest

gen-corim <scheme> <evidence-file> --template-dir=<dir> [flags]
```

| scheme | evidence | generates |
|---|---|---|
| `psa` | PSA token | reference values and the IAK, profile `tag:arm.com,2025:psa#1.0.0` |
| `cca` | CCA token | one CoRIM for the platform (with the CPAK) and one for the realm; `--part` selects one |
| `snp` | AMD SEV-SNP report | reference values, profile `tag:amd.com,2025:snp-corim-profile` |

The examples run as written from a clone of this repository. `gen-corim <scheme> --help`
describes every flag.

```sh
gen-corim psa data/psa/psa-evidence.cbor \
	--key=data/keys/es256-pub.json --template-dir=data/templates/psa

gen-corim cca data/cca/tf-rmm/cca_token.cbor \
	--key=data/cca/tf-rmm/cca_platform.pub --template-dir=data/templates/cca

# the machine the report came from
gen-corim snp data/snp/report.bin --skip-verify --template-dir=data/templates/snp

# VMs that have not been launched yet: one CoMID per vCPU count up to max-vcpus
gen-corim snp data/snp/report.bin --skip-verify --template-dir=data/templates/snp \
	--ovmf=data/snp/OVMF_CODE.cc.fd --launch-config=data/snp/launch-config.json
```

Output goes to `--output-dir` as `<scheme>[-<part>]-endorsements.<format>`, or to `--corim-file`
when the run produces a single CoRIM. `--format` is `cbor` or `json`.

### Templates

Who created a CoRIM and how long it is valid cannot be derived from evidence, so it comes from
the directory named by `--template-dir`. Working examples are under
[data/templates](data/templates).

| file | holds | required |
|---|---|---|
| `corim-template.json` | `entities`, `validity`, `dependent-rims` | always |
| `comid-template.json` | `lang`, `tag-identity.version`, `entities` | always |
| `meta-template.json` | the signer of the CoRIM | only with `--signing-key` |

The profile comes from the evidence and the ids are generated, so a template carrying a
`profile`, a `corim-id` or a `tag-identity.id` is rejected. Triples in `comid-template.json` are
ignored. Ids are random UUIDs, prefixed with `--id-prefix` if given; `--seed` derives them from
the seed instead, which makes an unsigned CoRIM reproducible byte for byte.

### Verifying the evidence

The same flags apply to every scheme.

| given | what is checked |
|---|---|
| `--skip-verify` | nothing |
| `--key` | the evidence signature. A certificate is only a container for its key |
| `--key` and `--trust-anchors` | the certificate chain, to those anchors, and then the signature |

`--crl` adds revocation lists to the chain check. Under the default `--crl-policy=strict` an
issuer that no list covers fails; `permissive` skips it. Anchors and lists are PEM or DER files
and both flags repeat. The OS trust store is never consulted.

`snp` takes a VCEK or VLEK certificate as `--key`, or reads it from an extended report. It
ships AMD's roots for Milan, Genoa and Turin and verifies the certificate against them by
default, so `--trust-anchors` is only needed for other product lines. Nothing is fetched from
the network; [snpguest](https://github.com/virtee/snpguest) gets what a report needs:

```sh
snpguest fetch vcek pem ./certs report.bin
gen-corim snp report.bin --key=./certs/vcek.pem --template-dir=data/templates/snp
```

### Signing the CoRIM

`--signing-key` takes a JWK and produces a signed CoRIM, always CBOR, whose key id is the `kid`
of the JWK. `--signing-cert` and `--intermediate-certs` (PEM or DER) embed the certificate chain
of that key in the `x5chain` header.

```sh
gen-corim psa data/psa/psa-evidence.cbor \
	--key=data/keys/es256-pub.json --template-dir=data/templates/psa \
	--signing-key=data/keys/es256-priv.json
```

## Developing

```sh
make test             # unit tests
make presubmit        # coverage and lint, run before pushing
make regen-testdata   # rewrite the golden CoRIMs under data/golden
```

The tests compare the output against golden CoRIMs byte for byte, so a change in output shape
has to be acknowledged with `make regen-testdata`. The commit that added a test vector under
`data/` says where it came from.

### Adding a scheme

Implement [`scheme.Scheme`](scheme/scheme.go) in a package under `schemes/` and add its
constructor to `DefaultSchemes` in [cmd/schemes.go](cmd/schemes.go). A scheme supplies its help
text, its flags and a `Generate` method that reads the evidence file and returns CoMIDs.
Embedding [`scheme.VerifyOptions`](scheme/verify.go) gives it the verification flags above, and
[`schemetest`](scheme/schemetest/schemetest.go) drives it in tests. Templates, ids, CoRIM
assembly, signing, encoding and file naming are shared.

## License

Apache 2.0
