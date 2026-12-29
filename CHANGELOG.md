# Changelog

Every release is listed here with what changed and what users need to do. Security fixes
name the vulnerability and its identifier (CVE or GitHub advisory) when there is one.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.2.0]

### Changed
- **The log that witnesses cosign has a new name**: `rightsframes.online/anchor-log/` and the
  hash of anchor 1, under RightsFrames' own domain, instead of `rightsframes/anchor-log/` and
  that hash. A witnessed checkpoint must carry the new name. One under the old name is refused,
  because accepting both would let a node have witnesses cosign two histories, one under each.
- COSE receipts keep the name they have, `rightsframes/anchor-log/` and the hash: every one
  already signed carries it.

### Fixed
- The README and the security policy said to install the package from PyPI, where it is not yet.
  They now name the wheel of the GitHub release, which no longer waits for PyPI.

### Upgrading
- Evidence bundles without a witnessed checkpoint, receipts and append-only proofs verify as
  before.
- A bundle whose checkpoint has the old name fails with "the checkpoint is for another log".
  Check it with 0.1.0, or ask for one exported after the node's witnesses cosigned the new name.

## [0.1.0]

First release as a package of its own. The code is the independent verifier from
RightsFrames (`verifier/` in RightsFrames-Termux), unchanged, now installable with pip.

### Added
- The `rightsframes-verify` command and `python -m rightsframes_verify`: evidence bundles
  (`rf.evidence.v1` to `v4`), receipts (`--receipt`) and append-only proofs
  (`--consistency`), with anchor pins, key pins and witnesses.
- `python -m rightsframes_verify.rf_timestamp` (RFC 3161 time-stamps with revocation
  evidence) and `python -m rightsframes_verify.rf_cose` (COSE Receipts, RFC 9942).
- Tests on genuine evidence from a RightsFrames node, signature suites v5 and v6
  (`tests/fixtures/`), with tampering and hostile-input cases.
- CI on Linux, Windows and macOS, CodeQL, OpenSSF Scorecard, and releases published to
  PyPI by trusted publishing with build provenance.

### Upgrading
- Nothing to change for RightsFrames users: the command takes the same arguments and
  gives the same exit codes as `verifier/rf_verify.py`.
