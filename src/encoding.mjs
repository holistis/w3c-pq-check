// Small strict encoders and decoders used by the check. Own code, no library.

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || /[^0-9a-f]/.test(hex)) {
    throw new Error('bad lowercase hex');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function bytesToHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function b64urlEncode(bytes) {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64URL[n >> 18] + B64URL[(n >> 12) & 63] + B64URL[(n >> 6) & 63] + B64URL[n & 63];
  }
  if (bytes.length - i === 1) {
    const n = bytes[i] << 16;
    out += B64URL[n >> 18] + B64URL[(n >> 12) & 63];
  } else if (bytes.length - i === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += B64URL[n >> 18] + B64URL[(n >> 12) & 63] + B64URL[(n >> 6) & 63];
  }
  return out;
}

// Strict decode: URL-safe alphabet only, no padding, and the unused trailing
// bits must be zero (so that encode(decode(x)) === x).
export function b64urlDecode(s) {
  if (typeof s !== 'string') throw new Error('not a string');
  if (s.length % 4 === 1) throw new Error('bad base64url length');
  const vals = [];
  for (const ch of s) {
    const v = B64URL.indexOf(ch);
    if (v < 0) throw new Error('character outside the base64url alphabet: ' + JSON.stringify(ch));
    vals.push(v);
  }
  const out = [];
  for (let i = 0; i < vals.length; i += 4) {
    const a = vals[i], b = vals[i + 1], c = vals[i + 2], d = vals[i + 3];
    if (c === undefined) {
      out.push((a << 2) | (b >> 4));
    } else if (d === undefined) {
      out.push((a << 2) | (b >> 4), ((b & 15) << 4) | (c >> 2));
    } else {
      out.push((a << 2) | (b >> 4), ((b & 15) << 4) | (c >> 2), ((c & 3) << 6) | d);
    }
  }
  const bytes = Uint8Array.from(out);
  if (b64urlEncode(bytes) !== s) throw new Error('non canonical base64url (trailing bits not zero)');
  return bytes;
}

// Multibase with the base64url no pad header 'u'. Anything else is rejected.
export function multibaseDecodeU(s) {
  if (typeof s !== 'string' || s[0] !== 'u') throw new Error('expected multibase header u');
  return b64urlDecode(s.slice(1));
}

export function multibaseEncodeU(bytes) {
  return 'u' + b64urlEncode(bytes);
}

// Unsigned LEB128 varint at the start of a byte array.
export function readVarint(bytes) {
  let value = 0;
  let shift = 0;
  for (let i = 0; i < bytes.length; i++) {
    value += (bytes[i] & 0x7f) * 2 ** shift;
    if ((bytes[i] & 0x80) === 0) return { value, length: i + 1 };
    shift += 7;
    if (shift > 35) throw new Error('varint too long');
  }
  throw new Error('truncated varint');
}

export function writeVarint(value) {
  const out = [];
  let v = value;
  while (v >= 0x80) {
    out.push((v % 0x80) | 0x80);
    v = Math.floor(v / 0x80);
  }
  out.push(v);
  return Uint8Array.from(out);
}

// Split a multikey into its multicodec code and payload.
export function multikeyDecode(multibase) {
  const raw = multibaseDecodeU(multibase);
  const { value, length } = readVarint(raw);
  return { code: value, prefix: raw.slice(0, length), payload: raw.slice(length) };
}

// ---- minimal DER, enough for SubjectPublicKeyInfo and PKCS#8 ----

function derLen(n) {
  if (n < 0x80) return Uint8Array.of(n);
  if (n < 0x100) return Uint8Array.of(0x81, n);
  return Uint8Array.of(0x82, n >> 8, n & 0xff);
}

function concat(...parts) {
  const total = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function tlv(tag, body) {
  return concat(Uint8Array.of(tag), derLen(body.length), body);
}

// NIST algorithm OIDs 2.16.840.1.101.3.4.3.x, last arc given.
function algId(lastArc) {
  const oid = Uint8Array.of(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, lastArc);
  return tlv(0x30, tlv(0x06, oid));
}

export const OID_LAST_ARC = { 'ML-DSA-44': 17, 'ML-DSA-65': 18, 'ML-DSA-87': 19, 'SLH-DSA-SHA2-128s': 20 };

export function spkiDer(alg, rawPublicKey) {
  return tlv(0x30, concat(algId(OID_LAST_ARC[alg]), tlv(0x03, concat(Uint8Array.of(0), rawPublicKey))));
}

// PKCS#8 with the seed form for ML-DSA ([0] IMPLICIT OCTET STRING, 32 bytes).
export function pkcs8MlDsaSeedDer(alg, seed) {
  const priv = tlv(0x04, tlv(0x80, seed));
  return tlv(0x30, concat(Uint8Array.of(0x02, 0x01, 0x00), algId(OID_LAST_ARC[alg]), priv));
}

// PKCS#8 for SLH-DSA: the privateKey octet string holds the raw secret key.
export function pkcs8SlhDsaDer(alg, rawSecretKey) {
  return tlv(0x30, concat(Uint8Array.of(0x02, 0x01, 0x00), algId(OID_LAST_ARC[alg]), tlv(0x04, rawSecretKey)));
}
