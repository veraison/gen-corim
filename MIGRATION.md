# Migrating to gen-corim v2

gen-corim v2 calls the CoRIM libraries directly, so `evcli` and `cocli` no longer have to be
installed, and it absorbs the SEV-SNP support of `go-gen-ref`.

## From gen-corim v1

| v1 | now |
|---|---|
| `gen-corim psa evidence.cbor key.json -t templates` | `gen-corim psa evidence.cbor -k key.json -t templates` |
| `cca` produced one CoRIM | `cca` produces two, one per profile; see `--part` |
| templates targeted corim v1 and set `profiles` | templates target the v2 profiles; the profile comes from the evidence and a template setting one is rejected |
| templates set `corim-id` and `tag-identity.id` | ids are generated and a template setting one is rejected; `--seed` makes them reproducible |

The output shape changed with corim v2 as well. A PSA measurement is keyed by the string
`psa.software-component` instead of a `psa-refval-id`, and the signer ID travels in the
measurement's `cryptokeys`. Consumers of the generated CoRIMs need updating accordingly.

A token that contradicts itself about its hash algorithm is rejected rather than reinterpreted.
The `cca-evidence.cbor` vector of the old repository is one: its realm names SHA-256 while
carrying 64 byte measurements, so only its platform part still generates.

## From go-gen-ref

```sh
# before
go-gen-ref sevsnp -r report.bin -c vmconfig.yaml -o OVMF_CODE.fd -f out.cbor

# now
gen-corim snp report.bin --launch-config=launch.json --ovmf=OVMF_CODE.fd \
	--corim-file=out.cbor --template-dir=templates --skip-verify
```

| go-gen-ref | now |
|---|---|
| `-r`/`--report` | positional argument, as for every scheme |
| `-c` vmconfig, `-f` output | `-l` launch config, `-c` output |
| `-o`/`--ovmf` | `--ovmf`; `-o` is the output directory |
| `vmconfig.yaml` | `launch-config.json`, with `maxvcpus`/`model` renamed `max-vcpus`/`cpu-model` |
| guest features and VMM fixed at `0x1` and QEMU | optional `guest-features` and `vmm-type`, with those defaults |
| `cspId` in the config | `--csp-id` |
| no CoRIM metadata | `--template-dir` |
| no verification | `--key`, or `--skip-verify` |
