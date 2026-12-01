// Prints the exact lines of input/index.html behind the editorial observations
// listed in RESULT.md. Reading text only, nothing here is a cryptographic check.
// Exit code 1 if an expected phrase is missing (the pinned input changed).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const file = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'input', 'index.html');
const lines = fs.readFileSync(file, 'utf8').split('\n');

const NOTES = [
  ['Instantiate Cryptosuite says proofEncoding is base64', /`proofEncoding` set to `base64`/, 1],
  ['DataIntegrityProof section says base-64-url-nopad', /base-64-url-nopad header/, 1],
  ['SLH-DSA suite table intro says ML-DSA cryptosuites', /family of ML-DSA cryptosuites given in \[\[\[#SLHSuiteTable\]\]\]/, 1],
  ['Secret key paragraph says raw public key bytes (second hit is the secret key text)', /followed by the raw public key bytes/, 2],
  ['Mentions of did:key in the spec text (outside included vectors)', /did:key/, 0],
];

let bad = 0;
for (const [label, re, expected] of NOTES) {
  const hits = lines.map((l, i) => (re.test(l) ? i + 1 : 0)).filter(Boolean);
  const ok = expected === 0 ? true : hits.length === expected;
  if (!ok) bad++;
  console.log(`${ok ? 'ok ' : 'BAD'} ${label}: lines ${hits.length ? hits.join(', ') : 'none'}`);
  for (const n of hits.slice(0, 3)) console.log(`      ${n}: ${lines[n - 1].trim()}`);
}
process.exit(bad ? 1 : 0);
