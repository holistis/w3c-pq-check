# Result

Subject: the six signed vectors (mldsa44, mldsa65, slhdsa128, each with jcs-2024
and rdfc-2024) in w3c/vc-di-quantum-resistant PR 51, fork head commit
34a44841217963934360f1d06df7703d5df85b1a. FALCON-512 and SQIsign vectors and the
selective disclosure vectors were not looked at.

Environment of the recorded run: Node v24.22.3 (OpenSSL 3.5.9 inside),
@noble/post-quantum 0.7.1 (npm registry time stamp 2026-08-27), OpenSSL command
line 3.5.5. Raw output: results/results.json. Every statement below is backed by
that file or by a test in test/check.test.mjs (22 tests, all passing in the
recorded run and in a fresh clone).

## Findings

1. All six signatures verify in two independent implementations (node:crypto,
   which uses OpenSSL, and the pure JavaScript noble library). The signed data is
   the hash of the proof configuration followed by the hash of the transformed
   document (64 bytes for SHA-256 suites, 96 bytes for the SHA-384 suite
   mldsa65). The mode is pure ML-DSA and pure SLH-DSA with an empty context.
   Order matters: swapping the two halves makes both implementations reject.

2. Deterministic re-signing matches for all six vectors. Signing the same data
   with the published secret key, in the deterministic mode, gives exactly the
   published proofValue bytes (2420, 3309 and 7856 bytes). Two implementations
   were used for this step: noble with extraEntropy false, and the OpenSSL
   command line with its deterministic option. Both match for every suite. A
   second noble run gives the same bytes. For ML-DSA a key re-derived from the
   seed gives the same signature too. There was no mismatch, so no further
   experiments (context string, prehash, hedged randomness, order of the
   concatenation) were needed.

3. The PR claim "deterministic signatures with common keys and seeds" holds for
   these six vectors. ML-DSA-44 and ML-DSA-65 use the same 32 byte seed. The jcs
   and rdfc vector of one algorithm use the same key. Each seed derives exactly
   the published public key and expanded secret key, in noble and (public key
   only) in node:crypto. The SLH-DSA public key is the last 32 bytes of the
   published secret key, and noble derives the same key pair from the first 48
   bytes. Multicodec codes and sizes match the spec tables.

4. node:crypto cannot be used for the re-sign step. Its signatures are
   randomized: two signatures over the same data differ, they verify in noble,
   and they differ from the published bytes. That is expected for the hedged
   mode and is not a defect of the vectors. A probe that passed a deterministic
   flag to crypto.sign did not change this (scratch probe, not kept in this
   repo, so treat it as a note and not as a result).

5. No intermediate hash differed. For the three jcs suites the canonical bytes of
   the unsigned document and of the proof configuration produced by the own RFC
   8785 code are byte for byte equal to commonAlgs/transform-jcs-sha256.txt and
   commonAlgs/proofConfig-*-jcs-2024.txt, and the hashes equal both halves of
   commonAlgs/hashing-combined.json. Proof configuration hash and transform hash
   (first 16 hex digits, full values in results/results.json):

   | Suite | Proof configuration hash | Transformed document hash |
   | --- | --- | --- |
   | mldsa44-jcs-2024 | 76bf46e6029d83c6 | 6ca388adaff807c7 |
   | mldsa65-jcs-2024 (SHA-384) | dfef4db0d535feea | aa62b18bff16f29d |
   | slhdsa128-jcs-2024 | 1c47df127b82d8fe | 6ca388adaff807c7 |

   The RDFC rows were not recomputed. For them the check hashes the published
   canonical text files and compares with the published values (equal for all
   three), and checks that the five quads of each published proof configuration
   text carry exactly the proof options of the signed file (true for all three).
   That is a string level consistency check and not a canonicalization.

6. The unsigned part of each signed file equals inputs/employmentAuth.json, and
   the verificationMethod is did:key: followed by the publicKeyMultibase of the
   key file. All proofValues use the multibase header u (base64url without
   padding), with the decoded length the spec table gives.

7. The check can fail. The tests plant faults and require them to be caught:
   changing, removing, adding, duplicating, swapping, emptying, truncating and
   look-alike variants of the published canonical files, the published hash
   values, the signed document, the proof options and the proofValue (including
   padding, standard alphabet, wrong header, non zero trailing bits). Hedged
   signing is shown to differ from the published bytes, and the deterministic
   one is shown to equal them.

## Unexpected or worth a look

- The task description assumed proofValue would be base58btc. It is base64url without padding
  (header u), as the spec says at line 683 of input/index.html. The spec text at
  line 778 (Instantiate Cryptosuite) says proofEncoding is set to base64. These
  two lines disagree. Run `npm run spec-notes` to see them.
- The verificationMethod is a did:key whose multibase part starts with u
  (base64url), and it has no fragment. From memory the did:key method asks for
  base58btc (header z); this was not checked against the did:key text here.
- The issuer id inside each unsigned document is a did:key for another key
  (starting zDna) and is not equal to the verificationMethod of the proof (false
  for all six). The vectors verify as signatures. A verifier that also checks
  that the issuer controls the verification method would not accept them. This
  was only a string comparison.
- Editorial lines in input/index.html: line 972 introduces the SLH-DSA suite
  table as "the family of ML-DSA cryptosuites", and line 520 (secret key
  encoding) says the secret key is "followed by the raw public key bytes".
- The OpenSSL command line used for the deterministic re-sign (3.5.5) is a
  different build from the OpenSSL inside Node (3.5.9). Both are OpenSSL.
- The transform text for RDFC with SHA-384 differs from the SHA-256 one (blank
  node labels), as the spec says it may. The mldsa44 and slhdsa128 rdfc vectors
  share the SHA-256 text.

## What this does not show

- RDFC canonicalization was not recomputed. Three of the six vectors rely on the
  published RDFC hash values. A wrong RDFC output in the PR would not be seen
  here, as long as the hash of the published text matches. The signature only
  proves that the key holder signed those published hash bytes.
- It does not check the spec itself. The spec text was read only for the
  algorithm sections, key tables and the vector sections. The generic create
  proof and verify proof algorithms of the Data Integrity spec were not read.
  The data to sign (proof configuration hash, then document hash) was confirmed
  by the vectors verifying under that order for jcs, and by the note in the
  spec's hashing section.
- It checks one commit (34a4484) of PR 51, which was merged at that commit on
  4 December 2026. Later changes to the repository can change everything. Issue
  39 and the PR discussion were not read when the check was made.
- Independence has limits. node:crypto and the OpenSSL command line share one
  library family. Only noble is a separate code base. Agreement of two code bases
  with the published bytes is strong evidence, but no FIPS known answer test was
  run here.
- The deterministic result is specific to one reading of deterministic: the
  all zero rnd of FIPS 204 and opt_rand equal to PK.seed of FIPS 205, pure mode,
  empty context. Other constructions would give other bytes.
- Test keys are public. Nothing here says anything about key secrecy or about
  the security of the algorithms.
- The PR's own generator code was not read or run. Results depend on the Node,
  OpenSSL and noble versions named above.
