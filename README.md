# w3c-pq-check

An outside check of the six signed test vectors for ML-DSA-44, ML-DSA-65 and
SLH-DSA-SHA2-128s in pull request 51 of w3c/vc-di-quantum-resistant ("Add
ML-DSA-65, Update ML-DSA and SLH-DSA test vectors"). It asks two questions.
Does every signature verify? Does signing again with the same secret key give
exactly the same bytes? The PR says all vectors now use deterministic signatures
with common keys and seeds (issue 39).

This is a check of one commit (34a4484) of PR 51. The PR was merged on 4 December 2026 at exactly that commit, so the check describes the merged vectors; later changes to the repository are not covered. Read RESULT.md for the findings and
for what this does not show.

## Pinned input

- Repository: Wind4Greg/vc-di-quantum-resistant (the fork behind PR 51)
- Commit: 34a44841217963934360f1d06df7703d5df85b1a
- Files: input/ holds unchanged copies. Paths and git blob ids are in
  INPUT-SOURCE.txt. SHA-256 values are in input/INPUT-MANIFEST.sha256.
- A test checks that input/ matches the manifest exactly (no extra, no missing
  file, no changed byte).

No other test vectors and no other implementations of the suites are used.

## Reproduce

Needs Node 24.8 or later (ML-DSA in node:crypto since 24.6, SLH-DSA since 24.8)
and network access once, for the pinned npm package.

    npm run setup && npm run check

Then run the tests, which include the planted fault tests (under a minute):

    npm test

`npm run check` writes results/results.json and prints the table below. The
OpenSSL command line column is skipped when `openssl` (3.5 or later) is not on
the PATH. Set the OPENSSL environment variable to point at another binary.

`npm run spec-notes` prints the lines of input/index.html behind the editorial
notes in RESULT.md.

## Result

Run with Node v24.22.3 (OpenSSL 3.5.9 inside), @noble/post-quantum 0.7.1,
OpenSSL command line 3.5.5.

| Suite | Canonicalization recomputed | Hashes equal to PR | Verify node:crypto | Verify noble | Deterministic re-sign equal (noble) | Deterministic re-sign equal (OpenSSL CLI) |
| --- | --- | --- | --- | --- | --- | --- |
| mldsa44-jcs-2024 | yes | yes | yes | yes | yes | yes |
| mldsa44-rdfc-2024 | no | yes | yes | yes | yes | yes |
| mldsa65-jcs-2024 | yes | yes | yes | yes | yes | yes |
| mldsa65-rdfc-2024 | no | yes | yes | yes | yes | yes |
| slhdsa128-jcs-2024 | yes | yes | yes | yes | yes | yes |
| slhdsa128-rdfc-2024 | no | yes | yes | yes | yes | yes |

How to read the columns:

- Canonicalization recomputed: yes means this repo canonicalized the unsigned
  document and the proof configuration itself (own RFC 8785 code, no library)
  and compared the bytes with the PR files. no means canonicalization was NOT
  recomputed (RDFC is not implemented here).
- Hashes equal to PR: for jcs, the SHA-256 or SHA-384 of our own canonical bytes
  equals both halves of the value in commonAlgs/hashing-combined.json. For rdfc,
  the hash of the published canonical text files equals both halves of that
  value. The text itself is taken as given.
- Verify: the proofValue (multibase base64url, header u) verified against the
  public key in the verificationMethod. The signed data is the proof
  configuration hash followed by the document hash. For rdfc this data is the
  published hashing value.
- Deterministic re-sign: the same data signed again with the published secret
  key in the deterministic mode of FIPS 204 and FIPS 205, compared byte for byte
  with the published proofValue. node:crypto has no deterministic mode (it signs
  randomized), so noble (extraEntropy false) and the OpenSSL command line
  (deterministic option) are used for this column.

## Layout

- src/jcs.mjs: own RFC 8785 canonicalization
- src/encoding.mjs: strict base64url, varint, multikey and DER helpers
- src/impl.mjs: node:crypto and noble wrappers
- src/opensslcli.mjs: optional OpenSSL command line signing
- src/check.mjs: the check (library and command line)
- src/spec-notes.mjs: prints spec text lines behind the editorial notes
- test/check.test.mjs: harness tests and planted fault tests
- tools/package.json and package-lock.json: the pinned dependency
- results/results.json: output of the last run (reproduced byte for byte in a
  fresh clone)

## Licence

Apache-2.0 (see LICENSE). input/ keeps the licence of the source project (see
NOTICE).
