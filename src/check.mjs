// Independent check of the six signed test vectors (mldsa44, mldsa65, slhdsa128;
// jcs-2024 and rdfc-2024) in the pinned copy of w3c/vc-di-quantum-resistant PR 51.
//
// Usage: node src/check.mjs [--json results/results.json]
//
// RDFC canonicalization is NOT recomputed. For rdfc suites the published hash
// values are used as the signed data, and the published canonical text files
// are only hashed.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { canonicalBytes } from './jcs.mjs';
import { hexToBytes, bytesToHex, b64urlDecode, multikeyDecode } from './encoding.mjs';
import { ALGS, noble, nodeVerify, nobleVerify, nobleSignDeterministic, nobleKeygen, nodePublicFromSeed, nodeSign } from './impl.mjs';
import { opensslVersion, opensslSignDeterministic, opensslVerify } from './opensslcli.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.join(here, '..');
export const INPUT = path.join(ROOT, 'input');

export const SUITES = [
  { id: 'mldsa44-jcs-2024', alg: 'ML-DSA-44', canon: 'jcs', hash: 'sha256', key: 'mldsa44' },
  { id: 'mldsa44-rdfc-2024', alg: 'ML-DSA-44', canon: 'rdfc', hash: 'sha256', key: 'mldsa44' },
  { id: 'mldsa65-jcs-2024', alg: 'ML-DSA-65', canon: 'jcs', hash: 'sha384', key: 'mldsa65' },
  { id: 'mldsa65-rdfc-2024', alg: 'ML-DSA-65', canon: 'rdfc', hash: 'sha384', key: 'mldsa65' },
  { id: 'slhdsa128-jcs-2024', alg: 'SLH-DSA-SHA2-128s', canon: 'jcs', hash: 'sha256', key: 'slh128s' },
  { id: 'slhdsa128-rdfc-2024', alg: 'SLH-DSA-SHA2-128s', canon: 'rdfc', hash: 'sha256', key: 'slh128s' },
];

const read = (rel) => fs.readFileSync(path.join(INPUT, rel));
const readJson = (rel) => JSON.parse(read(rel).toString('utf8'));
const sha = (name, bytes) => new Uint8Array(crypto.createHash(name).update(bytes).digest());
const eqBytes = (a, b) => a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const concat = (a, b) => Uint8Array.from([...a, ...b]);
const deepEqual = (a, b) => JSON.stringify(sortKeys(a)) === JSON.stringify(sortKeys(b));
function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])]));
  return v;
}
export function firstDiff(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return i;
  return a.length === b.length ? -1 : n;
}
function rdfcConfigCarriesOptions(text, o) {
  const want = [
    `<http://purl.org/dc/terms/created> "${o.created}"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`,
    `<http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/security#DataIntegrityProof> .`,
    `<https://w3id.org/security#cryptosuite> "${o.cryptosuite}"^^<https://w3id.org/security#cryptosuiteString> .`,
    `<https://w3id.org/security#proofPurpose> <https://w3id.org/security#${o.proofPurpose}> .`,
    `<https://w3id.org/security#verificationMethod> <${o.verificationMethod}> .`,
  ];
  // canonical N-Quads end every line, the last one too, with a line feed
  if (!text.endsWith('\n')) return false;
  const lines = text.slice(0, -1).split('\n');
  return lines.length === want.length && want.every((w, i) => lines[i] === '_:c14n0 ' + w);
}

function flipBit(bytes, index = 0) {
  const out = Uint8Array.from(bytes);
  out[index] ^= 1;
  return out;
}

// ---------------- keys ----------------

export function checkKeys() {
  const mldsa = readJson('inputs/KeysMLDSA.json');
  const slh = readJson('inputs/KeysSLHDSA.json');
  const out = {};
  for (const [name, alg] of [['mldsa44', 'ML-DSA-44'], ['mldsa65', 'ML-DSA-65']]) {
    const p = ALGS[alg];
    const k = mldsa[name];
    const pub = multikeyDecode(k.publicKeyMultibase);
    const sec = multikeyDecode(k.secretKeyMultibase);
    const sd = multikeyDecode(k.secretSeedMultibase);
    const seed = hexToBytes(k.secretSeedHex);
    const kp = nobleKeygen(alg, seed);
    out[name] = {
      alg,
      multibaseCodes: { public: pub.code, secret: sec.code, seed: sd.code },
      codesMatchSpec: pub.code === p.pkCode && sec.code === p.skCode && sd.code === p.seedCode,
      sizesMatchSpec: pub.payload.length === p.pk && sec.payload.length === p.sk && sd.payload.length === p.seed,
      multibaseEqualsHex: bytesToHex(pub.payload) === k.publicKeyHex && bytesToHex(sec.payload) === k.secretKeyHex && bytesToHex(sd.payload) === k.secretSeedHex,
      seedDerivesPublicNoble: bytesToHex(kp.publicKey) === k.publicKeyHex,
      seedDerivesSecretNoble: bytesToHex(kp.secretKey) === k.secretKeyHex,
      seedDerivesPublicNode: bytesToHex(nodePublicFromSeed(alg, seed)) === k.publicKeyHex,
      seedHex: k.secretSeedHex,
    };
  }
  {
    const alg = 'SLH-DSA-SHA2-128s';
    const p = ALGS[alg];
    const k = slh.slh128s;
    const pub = multikeyDecode(k.publicKeyMultibase);
    const sec = multikeyDecode(k.secretKeyMultibase);
    const skBytes = hexToBytes(k.secretKeyHex);
    // The secret key is SK.seed || SK.prf || PK.seed || PK.root (16 bytes each).
    // Re-deriving PK.root from SK.seed and PK.seed checks the key pair is consistent.
    const kp = nobleKeygen(alg, skBytes.slice(0, 48));
    out.slh128s = {
      alg,
      multibaseCodes: { public: pub.code, secret: sec.code },
      codesMatchSpec: pub.code === p.pkCode && sec.code === p.skCode,
      sizesMatchSpec: pub.payload.length === p.pk && sec.payload.length === p.sk,
      multibaseEqualsHex: bytesToHex(pub.payload) === k.publicKeyHex && bytesToHex(sec.payload) === k.secretKeyHex,
      publicIsTailOfSecret: bytesToHex(skBytes.slice(32)) === k.publicKeyHex,
      keygenFromFirst48BytesDerivesPublic: bytesToHex(kp.publicKey) === k.publicKeyHex,
      keygenFromFirst48BytesDerivesSecret: bytesToHex(kp.secretKey) === k.secretKeyHex,
    };
  }
  out.sameSeedForMldsa44AndMldsa65 = mldsa.mldsa44.secretSeedHex === mldsa.mldsa65.secretSeedHex;
  return out;
}

// ---------------- vectors ----------------

export function loadVector(suite) {
  const doc = readJson(`${suite.id}/signed-${suite.id}.json`);
  return doc;
}

export function checkVector(suite, ctx = {}) {
  const keys = ctx.keys ?? { ...readJson('inputs/KeysMLDSA.json'), ...readJson('inputs/KeysSLHDSA.json') };
  const hashing = ctx.hashing ?? readJson('commonAlgs/hashing-combined.json');
  const unsignedInput = ctx.unsignedInput ?? readJson('inputs/employmentAuth.json');
  const signed = ctx.signed ?? loadVector(suite);
  const rd = ctx.read ?? read;
  const alg = suite.alg;
  const p = ALGS[alg];
  const r = { suite: suite.id, alg, canon: suite.canon, hash: suite.hash, canonicalizationRecomputed: suite.canon === 'jcs' };

  const { proof, ...unsigned } = signed;
  const { proofValue, ...options } = proof;
  r.unsignedEqualsInputDocument = deepEqual(unsigned, unsignedInput);

  // Public key from the verificationMethod (did:key:<multibase>), compared with the key files.
  const vm = options.verificationMethod;
  let vmKey = null;
  try {
    if (typeof vm === 'string' && vm.startsWith('did:key:')) vmKey = multikeyDecode(vm.slice('did:key:'.length));
  } catch {
    vmKey = null; // a malformed key is reported through verificationMethodCodeMatchesAlg
  }
  const keyFile = keys[suite.key];
  r.verificationMethodIsKeyFilePublicKey = vm === 'did:key:' + keyFile.publicKeyMultibase;
  r.verificationMethodCodeMatchesAlg = !!vmKey && vmKey.code === p.pkCode && vmKey.payload.length === p.pk;
  const publicKey = vmKey ? vmKey.payload : hexToBytes(keyFile.publicKeyHex);
  const secretKey = hexToBytes(keyFile.secretKeyHex);

  r.proofOptions = {
    cryptosuiteIsSuiteName: options.cryptosuite === suite.id,
    type: options.type,
    proofPurpose: options.proofPurpose,
    created: options.created,
    keys: Object.keys(options),
  };

  // proofValue
  let sig = null;
  try {
    sig = b64urlDecode(proofValue.startsWith('u') ? proofValue.slice(1) : '!');
    r.proofValue = { header: proofValue[0], decodedBytes: sig.length, expectedBytes: p.sig, lengthMatchesSpec: sig.length === p.sig };
  } catch (e) {
    r.proofValue = { error: e.message };
  }

  // Intermediate values.
  const hashFn = (b) => sha(suite.hash === 'sha256' ? 'sha256' : 'sha384', b);
  const half = suite.hash === 'sha256' ? 32 : 48;
  const published = hexToBytes(hashing[suite.id]);
  r.publishedHash = { hex: hashing[suite.id], bytes: published.length, bytesExpected: 2 * half };
  const pubConfigHash = published.slice(0, half);
  const pubTransformHash = published.slice(half);

  let hashData;
  if (suite.canon === 'jcs') {
    const transformed = canonicalBytes(unsigned);
    const config = canonicalBytes({ '@context': unsigned['@context'], ...options });
    const cfgFile = rd(`commonAlgs/proofConfig-${suite.id}.txt`);
    const trFile = rd('commonAlgs/transform-jcs-sha256.txt');
    const ownConfigHash = hashFn(config);
    const ownTransformHash = hashFn(transformed);
    hashData = concat(ownConfigHash, ownTransformHash);
    r.intermediates = {
      proofConfigBytesEqualPublishedFile: eqBytes(config, cfgFile),
      transformedBytesEqualPublishedFile: eqBytes(transformed, trFile),
      proofConfigHashEqualsPublished: eqBytes(ownConfigHash, pubConfigHash),
      transformedHashEqualsPublished: eqBytes(ownTransformHash, pubTransformHash),
      combinedEqualsPublished: eqBytes(hashData, published),
      ownProofConfigHash: bytesToHex(ownConfigHash),
      ownTransformedHash: bytesToHex(ownTransformHash),
    };
    r.hashesEqualPublished = r.intermediates.combinedEqualsPublished;
  } else {
    // Canonicalization NOT recomputed: only hash the published canonical text.
    const trName = suite.hash === 'sha384' ? 'transform-rdfc-sha384.txt' : 'transform-rdfc-sha256.txt';
    const cfgFile = rd(`commonAlgs/proofConfig-${suite.id}.txt`);
    const trFile = rd(`commonAlgs/${trName}`);
    hashData = published; // the published hash value is the input to signing
    r.intermediates = {
      note: 'canonicalization not recomputed; published canonical text is only hashed',
      // String level consistency only (not a canonicalization): the five quads of the published proof
      // configuration text must carry exactly the proof options of the signed file.
      publishedProofConfigTextCarriesProofOptions: rdfcConfigCarriesOptions(cfgFile.toString('utf8'), options),
      hashOfPublishedProofConfigTextEqualsPublishedHash: eqBytes(hashFn(cfgFile), pubConfigHash),
      hashOfPublishedTransformTextEqualsPublishedHash: eqBytes(hashFn(trFile), pubTransformHash),
    };
    r.hashesEqualPublished = r.intermediates.hashOfPublishedProofConfigTextEqualsPublishedHash && r.intermediates.hashOfPublishedTransformTextEqualsPublishedHash;
  }
  r.signedDataBytes = hashData.length;

  // Verification with two implementations.
  if (sig) {
    r.verify = {
      nodeCrypto: nodeVerify(alg, publicKey, hashData, sig),
      noble: nobleVerify(alg, publicKey, hashData, sig),
    };
    // Negative controls: the same call must fail for a damaged signature and for a damaged message.
    r.negativeControls = {
      flippedSignatureBitRejected: !nodeVerify(alg, publicKey, hashData, flipBit(sig, 0)) && !nobleVerify(alg, publicKey, hashData, flipBit(sig, 0)),
      flippedMessageBitRejected: !nodeVerify(alg, publicKey, flipBit(hashData, 0), sig) && !nobleVerify(alg, publicKey, flipBit(hashData, 0), sig),
      swappedHalvesRejected: !nodeVerify(alg, publicKey, concat(hashData.slice(half), hashData.slice(0, half)), sig) && !nobleVerify(alg, publicKey, concat(hashData.slice(half), hashData.slice(0, half)), sig),
    };

    if (!ctx.fast) {
      // Determinism: sign again with the published secret key in deterministic mode.
      const again = nobleSignDeterministic(alg, secretKey, hashData);
      const idx = firstDiff(again, sig);
      r.deterministicResign = { implementation: 'noble extraEntropy=false', equalToPublished: idx === -1, firstDifferingByte: idx, resignBytes: again.length };
      r.deterministicResignVerifiesNode = nodeVerify(alg, publicKey, hashData, again);
      // Two more experiments that separate "deterministic" from "equal by luck of the key form":
      // a second deterministic signature, and (ML-DSA) one made with the key re-derived from the seed.
      r.deterministicResign.secondRunEqualsFirst = eqBytes(nobleSignDeterministic(alg, secretKey, hashData), again);
      if (alg.startsWith('ML-DSA')) {
        const fromSeed = nobleKeygen(alg, hexToBytes(keyFile.secretSeedHex)).secretKey;
        r.deterministicResign.seedDerivedKeyGivesSameSignature = eqBytes(nobleSignDeterministic(alg, fromSeed, hashData), sig);
      }

      // node:crypto signs in the hedged mode only. Check cross verification and that its output is randomized.
      const nodeSecret = alg.startsWith('ML-DSA') ? hexToBytes(keyFile.secretSeedHex) : secretKey;
      const n1 = nodeSign(alg, nodeSecret, hashData);
      const n2 = nodeSign(alg, nodeSecret, hashData);
      r.nodeSigning = {
        sigVerifiesNode: nodeVerify(alg, publicKey, hashData, n1),
        sigVerifiesNoble: nobleVerify(alg, publicKey, hashData, n1),
        twoSignaturesDiffer: !eqBytes(n1, n2),
        equalToPublished: eqBytes(n1, sig),
      };

      // Extra, same library family as node:crypto: OpenSSL command line, deterministic mode.
      if (ctx.opensslVersion) {
        try {
          const o = opensslSignDeterministic(alg, nodeSecret, hashData);
          r.opensslDeterministic = {
            version: ctx.opensslVersion,
            equalToPublished: eqBytes(o, sig),
            firstDifferingByte: firstDiff(o, sig),
            verifiesOpenssl: opensslVerify(alg, publicKey, hashData, sig),
          };
        } catch (e) {
          r.opensslDeterministic = { version: ctx.opensslVersion, error: e.message };
        }
      } else {
        r.opensslDeterministic = { skipped: 'openssl command line not found' };
      }
    }
  }
  r.issuerIdEqualsVerificationMethodDid = unsigned.issuer?.id === vm;
  r.verificationMethodHasFragment = typeof vm === 'string' && vm.includes('#');
  return r;
}

export function runAll() {
  const keys = { ...readJson('inputs/KeysMLDSA.json'), ...readJson('inputs/KeysSLHDSA.json') };
  const cli = opensslVersion();
  const ctx = { keys, hashing: readJson('commonAlgs/hashing-combined.json'), unsignedInput: readJson('inputs/employmentAuth.json'), opensslVersion: cli };
  return {
    tool: { node: process.version, nodeOpenssl: process.versions.openssl, noblePostQuantum: noble.version, opensslCli: cli },
    keys: checkKeys(),
    vectors: SUITES.map((s) => checkVector(s, ctx)),
  };
}

const yn = (b) => (b === true ? 'yes' : b === false ? 'NO' : 'n/a');

export function table(res) {
  const rows = [['suite', 'canon recomputed', 'hashes = PR', 'verify node', 'verify noble', 'resign = PR (noble)', 'resign = PR (openssl cli)']];
  for (const v of res.vectors) {
    rows.push([v.suite, yn(v.canonicalizationRecomputed), yn(v.hashesEqualPublished), yn(v.verify?.nodeCrypto), yn(v.verify?.noble), yn(v.deterministicResign?.equalToPublished), yn(v.opensslDeterministic?.equalToPublished)]);
  }
  const w = rows[0].map((_, i) => Math.max(...rows.map((r) => r[i].length)));
  return rows.map((r) => r.map((c, i) => c.padEnd(w[i])).join('  ')).join('\n');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const res = runAll();
  console.log(table(res));
  const i = process.argv.indexOf('--json');
  if (i > 0) {
    const out = path.resolve(process.argv[i + 1]);
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, JSON.stringify(res, null, 2) + '\n');
    console.log('wrote ' + path.relative(process.cwd(), out));
  }
}
