// Run with: npm test   (node --test "test/*.test.mjs")
// Part 1 tests the pieces of the harness (own JCS, strict decoders, input manifest).
// Part 2 states what the six pinned vectors do (full run, both implementations).
// Part 3 tests the tester: each planted fault must be caught by the check.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { canonicalize } from '../src/jcs.mjs';
import { b64urlDecode, b64urlEncode, readVarint, writeVarint, multikeyDecode } from '../src/encoding.mjs';
import { SUITES, INPUT, checkKeys, checkVector } from '../src/check.mjs';
import { opensslVersion } from '../src/opensslcli.mjs';
import { ALGS } from '../src/impl.mjs';

const rd = (rel) => fs.readFileSync(path.join(INPUT, rel));
const rdJson = (rel) => JSON.parse(rd(rel).toString('utf8'));
const clone = (x) => JSON.parse(JSON.stringify(x));
const cli = opensslVersion();

// ---------------------------------------------------------------- part 1

test('JCS: RFC 8785 section 3.2.2 example', () => {
  const input = '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}';
  const expected = '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}';
  assert.equal(canonicalize(JSON.parse(input)), expected);
});

test('JCS: RFC 8785 section 3.2.3 member order is by UTF-16 code units', () => {
  const o = {
    '€': 'Euro Sign',
    '\r': 'Carriage Return',
    '\ufb33': 'Hebrew Letter Dalet With Dagesh',
    '1': 'One',
    '\u{1f600}': 'Emoji: Grinning Face',
    '\u0080': 'Control',
    'ö': 'Latin Small Letter O With Diaeresis',
  };
  const out = canonicalize(o);
  // the canonical output writes the carriage return key as the two characters backslash and r
  const order = ['"\\r"', '"1"', '"\u0080"', '"ö"', '"€"', '"\u{1f600}"', '"\ufb33"'];
  const pos = order.map((k) => out.indexOf(k + ':'));
  assert.ok(pos.every((p) => p >= 0), out);
  assert.deepEqual([...pos].sort((x, y) => x - y), pos);
  // the emoji (surrogate pair D83D DE00) sorts before U+FB33, unlike a code point sort
  assert.ok(pos[5] < pos[6]);
});

test('JCS: rejects what RFC 8785 forbids', () => {
  assert.throws(() => canonicalize(NaN));
  assert.throws(() => canonicalize(Infinity));
  assert.throws(() => canonicalize('\ud800'));
  assert.throws(() => canonicalize('\udc00'));
  assert.equal(canonicalize(-0), '0');
  assert.equal(canonicalize('\u007f '), '"\u007f "');
});

test('base64url: strict decoder', () => {
  const bytes = Uint8Array.from([0xfb, 0xff, 0xfe, 1]);
  assert.equal(b64urlEncode(bytes), '-__-AQ');
  assert.deepEqual(b64urlDecode('-__-AQ'), bytes);
  assert.throws(() => b64urlDecode('-__-AQ=='), /alphabet/); // padding
  assert.throws(() => b64urlDecode('+//+AQ'), /alphabet/); // standard alphabet
  assert.throws(() => b64urlDecode('-__-AR'), /non canonical/); // trailing bits not zero
  assert.throws(() => b64urlDecode('A'), /length/);
});

test('varint: multicodec prefixes from the spec tables', () => {
  assert.deepEqual([...writeVarint(0x1210)], [0x90, 0x24]);
  assert.deepEqual([...writeVarint(0x1317)], [0x97, 0x26]);
  assert.deepEqual([...writeVarint(0x1220)], [0xa0, 0x24]);
  assert.equal(readVarint(Uint8Array.of(0x91, 0x24, 7)).value, 0x1211);
  assert.throws(() => readVarint(Uint8Array.of(0x91)));
});

test('input manifest lists exactly the files in input/ with matching SHA-256', () => {
  const lines = fs.readFileSync(path.join(INPUT, 'INPUT-MANIFEST.sha256'), 'utf8').trim().split('\n');
  const listed = new Map(lines.map((l) => {
    const m = /^([0-9a-f]{64}) \*(.+)$/.exec(l);
    assert.ok(m, 'bad manifest line: ' + l);
    return [m[2], m[1]];
  }));
  const found = [];
  (function walk(dir) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name !== 'INPUT-MANIFEST.sha256') found.push(path.relative(INPUT, p).split(path.sep).join('/'));
    }
  })(INPUT);
  assert.deepEqual(found.sort(), [...listed.keys()].sort());
  for (const [rel, hash] of listed) {
    assert.equal(crypto.createHash('sha256').update(rd(rel)).digest('hex'), hash, rel);
  }
});

// ---------------------------------------------------------------- part 2

test('keys: multibase, sizes, codes and seed derivation (noble and node:crypto)', () => {
  const k = checkKeys();
  for (const name of ['mldsa44', 'mldsa65']) {
    for (const f of ['codesMatchSpec', 'sizesMatchSpec', 'multibaseEqualsHex', 'seedDerivesPublicNoble', 'seedDerivesSecretNoble', 'seedDerivesPublicNode']) {
      assert.equal(k[name][f], true, `${name}.${f}`);
    }
  }
  for (const f of ['codesMatchSpec', 'sizesMatchSpec', 'multibaseEqualsHex', 'publicIsTailOfSecret', 'keygenFromFirst48BytesDerivesPublic', 'keygenFromFirst48BytesDerivesSecret']) {
    assert.equal(k.slh128s[f], true, `slh128s.${f}`);
  }
  assert.equal(k.sameSeedForMldsa44AndMldsa65, true);
});

for (const suite of SUITES) {
  test(`vector ${suite.id}: hashes, two verifiers, deterministic re-signature`, { timeout: 120000 }, () => {
    const r = checkVector(suite, { opensslVersion: cli });
    assert.equal(r.unsignedEqualsInputDocument, true);
    assert.equal(r.verificationMethodIsKeyFilePublicKey, true);
    assert.equal(r.verificationMethodCodeMatchesAlg, true);
    assert.equal(r.proofOptions.cryptosuiteIsSuiteName, true);
    assert.equal(r.proofValue.header, 'u');
    assert.equal(r.proofValue.lengthMatchesSpec, true);
    assert.equal(r.canonicalizationRecomputed, suite.canon === 'jcs');
    assert.equal(r.hashesEqualPublished, true);
    if (suite.canon === 'jcs') {
      for (const f of ['proofConfigBytesEqualPublishedFile', 'transformedBytesEqualPublishedFile', 'proofConfigHashEqualsPublished', 'transformedHashEqualsPublished', 'combinedEqualsPublished']) {
        assert.equal(r.intermediates[f], true, f);
      }
    }
    assert.equal(r.verify.nodeCrypto, true);
    assert.equal(r.verify.noble, true);
    assert.deepEqual(r.negativeControls, { flippedSignatureBitRejected: true, flippedMessageBitRejected: true, swappedHalvesRejected: true });
    assert.equal(r.deterministicResign.equalToPublished, true);
    assert.equal(r.deterministicResign.secondRunEqualsFirst, true);
    if (suite.alg.startsWith('ML-DSA')) assert.equal(r.deterministicResign.seedDerivedKeyGivesSameSignature, true);
    assert.equal(r.deterministicResignVerifiesNode, true);
    // node:crypto only signs in the hedged mode: its output verifies but is not the published bytes
    assert.equal(r.nodeSigning.sigVerifiesNode, true);
    assert.equal(r.nodeSigning.sigVerifiesNoble, true);
    assert.equal(r.nodeSigning.twoSignaturesDiffer, true);
    assert.equal(r.nodeSigning.equalToPublished, false);
    if (cli) {
      assert.equal(r.opensslDeterministic.equalToPublished, true);
      assert.equal(r.opensslDeterministic.verifiesOpenssl, true);
    }
  });
}

// ---------------------------------------------------------------- part 3

const jcsSuite = SUITES.find((s) => s.id === 'mldsa44-jcs-2024');
const jcs65 = SUITES.find((s) => s.id === 'mldsa65-jcs-2024');
const rdfcSuite = SUITES.find((s) => s.id === 'mldsa44-rdfc-2024');
const rdfc65 = SUITES.find((s) => s.id === 'mldsa65-rdfc-2024');
const rejected = (r) => r.verify === undefined || (r.verify.nodeCrypto === false && r.verify.noble === false);

function textMutations(buf) {
  const s = buf.toString('utf8');
  const m = Math.floor(s.length / 2);
  const swapAt = [...s].findIndex((c, i) => i > 10 && c !== s[i + 1]);
  const out = {
    change: s.slice(0, m) + (s[m] === 'x' ? 'y' : 'x') + s.slice(m + 1),
    remove: s.slice(0, m) + s.slice(m + 1),
    add: s + 'x',
    duplicate: s.slice(0, m) + s[m] + s.slice(m),
    swap: s.slice(0, swapAt) + s[swapAt + 1] + s[swapAt] + s.slice(swapAt + 2),
    empty: '',
    truncate: s.slice(0, -5),
    variant: s.replace(/[a-z]/, 'а'), // Cyrillic a
  };
  if (s.includes('\n')) {
    const lines = s.split('\n');
    out.removeLine = lines.slice(1).join('\n');
    out.duplicateLine = [lines[0], ...lines].join('\n');
    out.swapLines = [lines[1], lines[0], ...lines.slice(2)].join('\n');
    out.crlf = s.replace(/\n/g, '\r\n');
  }
  for (const [k, v] of Object.entries(out)) assert.notEqual(v, s, 'mutation ' + k + ' did not change the text');
  return Object.fromEntries(Object.entries(out).map(([k, v]) => [k, Buffer.from(v, 'utf8')]));
}

function withFile(rel, bytes) {
  return (r) => (r === rel ? bytes : rd(r));
}

test('tester: planted faults in the JCS published canonical files are caught', () => {
  for (const suite of [jcsSuite, jcs65]) {
    for (const [file, flag] of [[`commonAlgs/proofConfig-${suite.id}.txt`, 'proofConfigBytesEqualPublishedFile'], ['commonAlgs/transform-jcs-sha256.txt', 'transformedBytesEqualPublishedFile']]) {
      for (const [name, bytes] of Object.entries(textMutations(rd(file)))) {
        const r = checkVector(suite, { fast: true, read: withFile(file, bytes) });
        assert.equal(r.intermediates[flag], false, `${suite.id} ${file} ${name}`);
      }
    }
  }
});

test('tester: planted faults in the published RDFC canonical files are caught', () => {
  for (const suite of [rdfcSuite, rdfc65]) {
    const trName = suite.hash === 'sha384' ? 'transform-rdfc-sha384.txt' : 'transform-rdfc-sha256.txt';
    for (const [file, flag] of [[`commonAlgs/proofConfig-${suite.id}.txt`, 'hashOfPublishedProofConfigTextEqualsPublishedHash'], [`commonAlgs/${trName}`, 'hashOfPublishedTransformTextEqualsPublishedHash']]) {
      for (const [name, bytes] of Object.entries(textMutations(rd(file)))) {
        const r = checkVector(suite, { fast: true, read: withFile(file, bytes) });
        assert.equal(r.intermediates[flag], false, `${suite.id} ${file} ${name}`);
        assert.equal(r.hashesEqualPublished, false, `${suite.id} ${file} ${name}`);
      }
    }
  }
});

test('tester: planted faults in the published hash values are caught', () => {
  for (const suite of [jcsSuite, jcs65, rdfcSuite, rdfc65]) {
    const hashing = rdJson('commonAlgs/hashing-combined.json');
    const good = hashing[suite.id];
    const half = good.length / 2;
    const variants = {
      firstHalfChange: (good[0] === '0' ? '1' : '0') + good.slice(1),
      secondHalfChange: good.slice(0, half) + (good[half] === '0' ? '1' : '0') + good.slice(half + 1),
      swapHalves: good.slice(half) + good.slice(0, half),
      truncate: good.slice(0, -2),
      empty: '',
    };
    for (const [name, hex] of Object.entries(variants)) {
      const r = checkVector(suite, { fast: true, hashing: { ...hashing, [suite.id]: hex } });
      assert.equal(r.hashesEqualPublished, false, `${suite.id} ${name}`);
      if (suite.canon === 'rdfc') assert.equal(rejected(r), true, `${suite.id} ${name} must not verify`);
    }
  }
});

test('tester: planted faults in the signed document or proof options are caught (JCS)', () => {
  const faults = {
    changeValue: (d) => { d.credentialSubject.givenName = 'JOHM'; },
    removeField: (d) => { delete d.validUntil; },
    addField: (d) => { d.extra = 1; },
    duplicateArrayItem: (d) => { d.type.push(d.type[0]); },
    swapArrayItems: (d) => { d['@context'].reverse(); },
    emptySubject: (d) => { d.credentialSubject = {}; },
    truncateString: (d) => { d.name = d.name.slice(0, -1); },
    lookalike: (d) => { d.credentialSubject.familyName = 'SMΙTH'; }, // Greek capital iota
    changeCreated: (d) => { d.proof.created = '2023-02-24T23:36:39Z'; },
    removeOption: (d) => { delete d.proof.proofPurpose; },
    addOption: (d) => { d.proof.domain = 'example.org'; },
    changeSuiteName: (d) => { d.proof.cryptosuite = d.proof.cryptosuite.replace('jcs', 'rdfc'); },
    changeVerificationMethod: (d) => { const v = d.proof.verificationMethod; d.proof.verificationMethod = v.slice(0, 20) + (v[20] === 'A' ? 'B' : 'A') + v.slice(21); },
  };
  for (const suite of [jcsSuite, jcs65]) {
    for (const [name, fn] of Object.entries(faults)) {
      const signed = clone(rdJson(`${suite.id}/signed-${suite.id}.json`));
      fn(signed);
      const r = checkVector(suite, { fast: true, signed });
      assert.equal(r.hashesEqualPublished === true && r.verify?.nodeCrypto === true && r.verify?.noble === true, false, `${suite.id} ${name} slipped through`);
    }
  }
});

test('tester: planted faults in proofValue are caught', () => {
  for (const suite of [jcsSuite, rdfcSuite, jcs65]) {
    const good = rdJson(`${suite.id}/signed-${suite.id}.json`).proof.proofValue;
    const m = Math.floor(good.length / 2);
    const variants = {
      change: good.slice(0, m) + (good[m] === 'A' ? 'B' : 'A') + good.slice(m + 1),
      remove: good.slice(0, m) + good.slice(m + 1),
      add: good + 'A',
      duplicate: good.slice(0, m) + good[m] + good.slice(m),
      swap: good.slice(0, 1) + good[2] + good[1] + good.slice(3),
      empty: '',
      truncate: good.slice(0, -4),
      standardAlphabet: good.replace(/-/g, '+').replace(/_/g, '/'),
      padded: good + '=',
      base58Header: 'z' + good.slice(1),
      lastCharTrailingBits: good.slice(0, -1) + (good.endsWith('A') ? 'B' : 'A'),
    };
    for (const [name, v] of Object.entries(variants)) {
      if (v === good) continue; // standardAlphabet may be a no-op for a signature without - or _
      const signed = clone(rdJson(`${suite.id}/signed-${suite.id}.json`));
      signed.proof.proofValue = v;
      const r = checkVector(suite, { fast: true, signed });
      assert.equal(rejected(r), true, `${suite.id} proofValue ${name}`);
    }
  }
});

test('tester: a signature over the wrong data is rejected by both implementations', () => {
  // use the mldsa65 signature with the hash half order of the mldsa44 suite: wrong key and wrong data
  const a = checkVector(jcs65, { fast: true });
  assert.equal(a.verify.nodeCrypto && a.verify.noble, true);
  const signed = clone(rdJson(`${jcs65.id}/signed-${jcs65.id}.json`));
  signed.proof.proofValue = rdJson(`${jcsSuite.id}/signed-${jcsSuite.id}.json`).proof.proofValue; // 2420 bytes, wrong size and key
  const b = checkVector(jcs65, { fast: true, signed });
  assert.equal(rejected(b), true);
  assert.equal(b.proofValue.lengthMatchesSpec, false);
});

test('tester: the determinism comparison can fail (hedged signing differs from the published bytes)', () => {
  const alg = 'ML-DSA-44';
  const keys = rdJson('inputs/KeysMLDSA.json').mldsa44;
  const hashing = rdJson('commonAlgs/hashing-combined.json');
  const data = Buffer.from(hashing['mldsa44-jcs-2024'], 'hex');
  const sk = Buffer.from(keys.secretKeyHex, 'hex');
  const published = Buffer.from(b64urlDecode(rdJson('mldsa44-jcs-2024/signed-mldsa44-jcs-2024.json').proof.proofValue.slice(1)));
  const hedged1 = Buffer.from(ALGS[alg].signer.sign(data, sk));
  const hedged2 = Buffer.from(ALGS[alg].signer.sign(data, sk));
  assert.notDeepEqual(hedged1, hedged2);
  assert.notDeepEqual(hedged1, published);
  const det = Buffer.from(ALGS[alg].signer.sign(data, sk, { extraEntropy: false }));
  assert.deepEqual(det, published);
});

test('tester: unrelated key material does not verify', () => {
  const k44 = multikeyDecode(rdJson('inputs/KeysMLDSA.json').mldsa44.publicKeyMultibase).payload;
  const sig65 = b64urlDecode(rdJson(`${jcs65.id}/signed-${jcs65.id}.json`).proof.proofValue.slice(1));
  let ok;
  try { ok = ALGS['ML-DSA-44'].signer.verify(sig65, new Uint8Array(96), k44); } catch { ok = false; }
  assert.equal(ok, false);
});

test('tester: planted faults in the proof options of an RDFC vector are caught by the string level check', () => {
  const faults = {
    created: (p) => { p.created = '2023-02-24T23:36:39Z'; },
    cryptosuite: (p) => { p.cryptosuite = p.cryptosuite.replace('rdfc', 'jcs'); },
    purpose: (p) => { p.proofPurpose = 'authentication'; },
    verificationMethod: (p) => { p.verificationMethod = p.verificationMethod.slice(0, -1) + (p.verificationMethod.endsWith('A') ? 'B' : 'A'); },
  };
  for (const suite of [rdfcSuite, rdfc65]) {
    assert.equal(checkVector(suite, { fast: true }).intermediates.publishedProofConfigTextCarriesProofOptions, true);
    for (const [name, fn] of Object.entries(faults)) {
      const signed = clone(rdJson(`${suite.id}/signed-${suite.id}.json`));
      fn(signed.proof);
      const r = checkVector(suite, { fast: true, signed });
      assert.equal(r.intermediates.publishedProofConfigTextCarriesProofOptions, false, `${suite.id} ${name}`);
    }
  }
});
