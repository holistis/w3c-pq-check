// Own implementation of the JSON Canonicalization Scheme (RFC 8785).
// No library is used. Input is a parsed JSON value, output is a JS string
// (encode it as UTF-8 to get the canonical bytes).
//
// Rules implemented:
//  - object members sorted by the UTF-16 code units of the member names
//  - no insignificant whitespace
//  - strings escaped as in RFC 8785 section 3.2.2.2: only the quotation mark,
//    the reverse solidus and the control characters below U+0020 are escaped
//    (\b \t \n \f \r short forms, other controls as lowercase \u00xx)
//  - numbers use the ECMAScript number to string conversion (String(n));
//    NaN and Infinity are rejected
//  - lone surrogates in strings are rejected (RFC 8785 requires well formed
//    Unicode)

function escapeString(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new Error('lone high surrogate in string');
      out += s[i] + s[i + 1];
      i++;
      continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) throw new Error('lone low surrogate in string');
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c === 0x08) out += '\\b';
    else if (c === 0x09) out += '\\t';
    else if (c === 0x0a) out += '\\n';
    else if (c === 0x0c) out += '\\f';
    else if (c === 0x0d) out += '\\r';
    else if (c < 0x20) out += '\\u' + c.toString(16).padStart(4, '0');
    else out += s[i];
  }
  return out + '"';
}

export function canonicalize(value) {
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'string') return escapeString(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('non finite number');
    return Object.is(value, -0) ? '0' : String(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort(); // default sort compares UTF-16 code units
    return '{' + keys.map((k) => escapeString(k) + ':' + canonicalize(value[k])).join(',') + '}';
  }
  throw new Error('unsupported type: ' + typeof value);
}

export function canonicalBytes(value) {
  return Buffer.from(canonicalize(value), 'utf8');
}
