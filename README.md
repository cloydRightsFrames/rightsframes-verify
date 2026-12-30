# rightsframes-verify

[![CI](https://github.com/cloydRightsFrames/rightsframes-verify/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cloydRightsFrames/rightsframes-verify/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cloydRightsFrames/rightsframes-verify/badge)](https://scorecard.dev/viewer/?uri=github.com/cloydRightsFrames/rightsframes-verify)

The independent verifier for [RightsFrames](https://github.com/cloydRightsFrames/RightsFrames-Termux)
evidence. It checks an evidence bundle, a single-entry receipt or an append-only proof
offline and says how far the result can be trusted, without trusting the operator who
produced it.

It imports nothing from RightsFrames: only the Python standard library and
[`cryptography`](https://cryptography.io). Every check is in this repository, under the MIT
license, so anyone can read exactly what "verified" means.

## Install

```
pip install https://github.com/cloydRightsFrames/rightsframes-verify/releases/download/v0.3.0/rightsframes_verify-0.3.0-py3-none-any.whl
```

The package is not on PyPI yet: if you find one with this name there, it is not this one.

From a checkout, with every dependency checked against a pinned hash:

```
pip install --require-hashes -r requirements/runtime.txt
pip install --no-deps .
```

Python 3.11 or newer.

## Use

```
rightsframes-verify bundle.zip --pin-anchor 4:5f3b5a5a...   # an evidence bundle
rightsframes-verify receipt.json --receipt --pin-anchor 4:5f3b5a5a...
rightsframes-verify proof.json --consistency --pin-anchor 1:adff9a7d...
rightsframes-verify bundle.zip --witness 'witness.example/w1+011943bb+BETV...'
rightsframes-verify receipt.json --receipt --disclosure disclosure.json --pin-anchor 4:5f3b5a5a...
```

`python -m rightsframes_verify` works the same way. `--json` prints one JSON report;
`--help` lists every option.

A pin (`--pin-anchor SEQ:SHA256`) is an anchor hash you hold **outside** the operator's
control: one you saved earlier, one from a published record, one a third party keeps. A
witness key (`--witness`) names a witness whose cosignature you trust. Without either, the
verifier can only say the evidence is internally consistent, because anyone holding the
operator's data and keys could have produced it.

An entry can have a private part that is not in the evidence, only its salted digest
(`private_sha256`). Whoever got that part from the operator checks it with `--disclosure`:
it must be what the entry committed to.

A bundle is read line by line, so a large one needs no more memory than a small one: one of
1,000,000 entries took 12 seconds and 31 MB. Its ledger may have up to 16 GiB;
`--max-member-gib` raises or lowers that.

## What the result means

| Exit | Status | Trust level | Meaning |
|---:|---|---|---|
| 0 | `VERIFIED` | `anchor_pinned` | Consistent, and the history extends an anchor you pinned. |
| 0 | `VERIFIED` | `witnessed` | Consistent, and the witnesses you named cosigned this history. |
| 10 | `VERIFIED` | `internal_only` | Consistent with itself only. This proves nothing about history on its own. |
| 1 | `FAILED` | | A check failed. The report says which. |
| 2 | | | The command line was wrong. |

The verifier fails closed. Malformed or hostile input ends in `FAILED` with a reason,
never in a crash.

## What it checks

- Every ledger entry's hash, recomputed from its content, and the hash chain linking them.
- The private part of an entry against the digest in the entry (`--disclosure`).
- Every anchor's Ed25519 signature, and its post-quantum signatures: ML-DSA-65 (suite v5),
  or ML-DSA-87 and SLH-DSA-SHA2-256s (suite v6). All of them must verify, and a move back
  to a weaker suite fails.
- RFC 9162 Merkle roots, inclusion proofs (receipts) and consistency proofs (append-only).
- Key rotations against keys committed in advance.
- C2SP checkpoints and witness cosignatures (Ed25519 cosignature/v1, ML-DSA-44).

Two more commands come with it:

```
python -m rightsframes_verify.rf_timestamp token.tst --digest HEX   # an RFC 3161 time-stamp
python -m rightsframes_verify.rf_cose receipt.cbor --key key.pem --entry-hash HEX   # a COSE Receipt (RFC 9942)
```

The first checks a time-stamp token against pinned TSA roots, with OCSP or CRL revocation
evidence (`--ocsp`, `--crl`). The second checks the IETF-standard form of a receipt.
`python -m rightsframes_verify.rf_witness` runs a reference C2SP witness.

The formats are specified in [docs/EVIDENCE-BUNDLE-SPEC.md](docs/EVIDENCE-BUNDLE-SPEC.md).
SLH-DSA is implemented here in pure Python and checked against NIST's ACVP vectors. The
C2SP code is checked against vectors written by the Go reference implementations.

## Tests

```
pip install --require-hashes -r requirements/runtime.txt -r requirements/test.txt
python -m pytest
```

The tests run genuine evidence made by a RightsFrames node (`tests/fixtures/`), tamper with
it the ways an attacker without the keys could, and feed the verifier hostile input. CI
runs them on Linux, Windows and macOS with Python 3.11 to 3.14. GitHub has had too few Macs since
November 2026, so the run on macOS can come hours after the others.

## Verifying a release

Releases are built in GitHub Actions from a tag and carry build provenance. To check a
downloaded file came from this repository's release workflow:

```
gh attestation verify rightsframes_verify-0.3.0-py3-none-any.whl --repo cloydRightsFrames/rightsframes-verify
```

Each GitHub release also lists the SHA-256 of every file.

## Status

The verifier is used by RightsFrames and tested as described above. **It has not had an
independent security audit yet.** The RightsFrames threat model is in
[THREAT_MODEL.md](https://github.com/cloydRightsFrames/RightsFrames-Termux/blob/main/docs/THREAT_MODEL.md),
and the claims a review should test are in
[INDEPENDENT-REVIEW-SCOPE.md](https://github.com/cloydRightsFrames/RightsFrames-Termux/blob/main/docs/INDEPENDENT-REVIEW-SCOPE.md).

This repository is the verifier's home. RightsFrames keeps an identical copy in its
`verifier/` directory.

## Contributing, security, license

- Bugs and ideas: [issues](https://github.com/cloydRightsFrames/rightsframes-verify/issues).
  Changes: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Vulnerabilities: privately, as [SECURITY.md](SECURITY.md) describes. Not in a public issue.
- License: [MIT](LICENSE). Copyright 2026 Charlie Loyd.
