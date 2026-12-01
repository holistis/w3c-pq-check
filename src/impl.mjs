// Wrappers around the two independent implementations used by the check:
//   1. node:crypto (OpenSSL), keys imported from DER built by our own encoder
//   2. @noble/post-quantum (pure JavaScript), pinned in tools/package.json
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spkiDer, pkcs8MlDsaSeedDer, pkcs8SlhDsaDer } from './encoding.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const nobleDir = path.join(here, '..', 'tools', 'node_modules', '@noble', 'post-quantum');

async function loadNoble() {
  try {
    const ml = await import(pathToFileURL(path.join(nobleDir, 'ml-dsa.js')).href);
    const slh = await import(pathToFileURL(path.join(nobleDir, 'slh-dsa.js')).href);
    const pkg = createRequire(import.meta.url)(path.join(nobleDir, 'package.json'));
    return { ml_dsa44: ml.ml_dsa44, ml_dsa65: ml.ml_dsa65, slh_dsa_sha2_128s: slh.slh_dsa_sha2_128s, version: pkg.version };
  } catch (e) {
    throw new Error('Cannot load @noble/post-quantum. Run: npm ci --prefix tools   (' + e.message + ')');
  }
}

export const noble = await loadNoble();

// Sizes in bytes from the spec tables (ML-DSA and SLH-DSA summary tables) and
// multicodec codes from the spec Multikey tables.
export const ALGS = {
  'ML-DSA-44': { signer: noble.ml_dsa44, node: 'ml-dsa-44', pk: 1312, sk: 2560, seed: 32, sig: 2420, pkCode: 0x1210, skCode: 0x1317, seedCode: 0x131a },
  'ML-DSA-65': { signer: noble.ml_dsa65, node: 'ml-dsa-65', pk: 1952, sk: 4032, seed: 32, sig: 3309, pkCode: 0x1211, skCode: 0x1318, seedCode: 0x131b },
  'SLH-DSA-SHA2-128s': { signer: noble.slh_dsa_sha2_128s, node: 'slh-dsa-sha2-128s', pk: 32, sk: 64, seed: 48, sig: 7856, pkCode: 0x1220, skCode: 0x131d },
};

// ---------- node:crypto ----------

function nodePublicKey(alg, rawPublicKey) {
  return crypto.createPublicKey({ key: Buffer.from(spkiDer(alg, rawPublicKey)), format: 'der', type: 'spki' });
}

export function nodeVerify(alg, rawPublicKey, message, signature) {
  try {
    return crypto.verify(null, message, nodePublicKey(alg, rawPublicKey), signature);
  } catch {
    return false;
  }
}

// Public key bytes as OpenSSL derives them from a 32 byte ML-DSA seed.
export function nodePublicFromSeed(alg, seed) {
  const priv = crypto.createPrivateKey({ key: Buffer.from(pkcs8MlDsaSeedDer(alg, seed)), format: 'der', type: 'pkcs8' });
  const spki = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' });
  return new Uint8Array(spki.subarray(spki.length - ALGS[alg].pk));
}

// node:crypto signing. OpenSSL signs in the hedged (randomized) mode, and
// node:crypto has no option to ask for the deterministic mode.
export function nodeSign(alg, secret, message) {
  let der;
  if (alg.startsWith('ML-DSA')) der = pkcs8MlDsaSeedDer(alg, secret); // secret = 32 byte seed
  else der = pkcs8SlhDsaDer(alg, secret); // secret = raw secret key
  const key = crypto.createPrivateKey({ key: Buffer.from(der), format: 'der', type: 'pkcs8' });
  return new Uint8Array(crypto.sign(null, message, key));
}

// ---------- noble ----------

export function nobleVerify(alg, rawPublicKey, message, signature) {
  try {
    return ALGS[alg].signer.verify(signature, message, rawPublicKey);
  } catch {
    return false;
  }
}

// Deterministic mode: extraEntropy false (all zero rnd for ML-DSA, PK.seed as
// opt_rand for SLH-DSA, as in FIPS 204 and FIPS 205).
export function nobleSignDeterministic(alg, rawSecretKey, message) {
  return ALGS[alg].signer.sign(message, rawSecretKey, { extraEntropy: false });
}

export function nobleKeygen(alg, seed) {
  return ALGS[alg].signer.keygen(seed);
}
