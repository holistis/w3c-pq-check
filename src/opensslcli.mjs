// Optional extra: the OpenSSL command line tool, used for DETERMINISTIC signing
// (pkeyutl -pkeyopt deterministic:1, OpenSSL 3.5 and later). node:crypto has no
// such option. This is the same library family as node:crypto, so it is not
// counted as a third independent implementation. If the tool is missing the
// functions report that and the caller skips the step.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { pkcs8MlDsaSeedDer, pkcs8SlhDsaDer, spkiDer } from './encoding.mjs';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = process.env.OPENSSL || 'openssl';

export function opensslVersion() {
  const r = spawnSync(BIN, ['version'], { encoding: 'utf8' });
  if (r.error || r.status !== 0) return null;
  return r.stdout.trim();
}

function withTemp(fn) {
  const dir = fs.mkdtempSync(path.join(root, '.tmp-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// secret: 32 byte seed for ML-DSA, raw 64 byte secret key for SLH-DSA.
export function opensslSignDeterministic(alg, secret, message) {
  return withTemp((dir) => {
    const keyFile = path.join(dir, 'k.der');
    const msgFile = path.join(dir, 'm.bin');
    const sigFile = path.join(dir, 's.bin');
    fs.writeFileSync(keyFile, alg.startsWith('ML-DSA') ? pkcs8MlDsaSeedDer(alg, secret) : pkcs8SlhDsaDer(alg, secret));
    fs.writeFileSync(msgFile, message);
    const r = spawnSync(BIN, ['pkeyutl', '-sign', '-keyform', 'DER', '-inkey', keyFile, '-rawin', '-in', msgFile, '-out', sigFile, '-pkeyopt', 'deterministic:1'], { encoding: 'utf8' });
    if (r.error || r.status !== 0) throw new Error('openssl pkeyutl failed: ' + (r.error?.message || r.stderr));
    return new Uint8Array(fs.readFileSync(sigFile));
  });
}

export function opensslVerify(alg, rawPublicKey, message, signature) {
  return withTemp((dir) => {
    const keyFile = path.join(dir, 'p.der');
    const msgFile = path.join(dir, 'm.bin');
    const sigFile = path.join(dir, 's.bin');
    fs.writeFileSync(keyFile, spkiDer(alg, rawPublicKey));
    fs.writeFileSync(msgFile, message);
    fs.writeFileSync(sigFile, signature);
    const r = spawnSync(BIN, ['pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', keyFile, '-rawin', '-in', msgFile, '-sigfile', sigFile], { encoding: 'utf8' });
    return !r.error && r.status === 0;
  });
}
