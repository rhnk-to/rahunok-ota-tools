// @ts-check
// Подмножество Expo SFV v0 (RFC 8941 dictionary): строки, токены и булевы ключи без
// параметров. Этого хватает для `expo-expect-signature` и `expo-signature`; всё прочее
// отвергается, а не угадывается.

const KEY_RE = /^[a-z*][a-z0-9_\-.*]*/;
const TOKEN_RE = /^[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]*/;

/**
 * @param {string} input
 * @returns {Map<string, string | true>}
 */
export function parseDictionary(input) {
  /** @type {Map<string, string | true>} */
  const result = new Map();
  let rest = input.trim();
  if (rest === '') return result;
  for (;;) {
    const keyMatch = KEY_RE.exec(rest);
    if (!keyMatch) throw new SyntaxError('sfv: invalid key');
    const key = keyMatch[0];
    rest = rest.slice(key.length);
    /** @type {string | true} */
    let value = true;
    if (rest.startsWith('=')) {
      rest = rest.slice(1);
      if (rest.startsWith('"')) {
        let i = 1;
        let out = '';
        for (;;) {
          if (i >= rest.length) throw new SyntaxError('sfv: unterminated string');
          const ch = rest[i];
          if (ch === '\\') {
            const next = rest[i + 1];
            if (next !== '"' && next !== '\\') throw new SyntaxError('sfv: invalid escape');
            out += next;
            i += 2;
            continue;
          }
          if (ch === '"') break;
          const code = ch.charCodeAt(0);
          if (code < 0x20 || code > 0x7e) throw new SyntaxError('sfv: invalid string char');
          out += ch;
          i += 1;
        }
        value = out;
        rest = rest.slice(i + 1);
      } else if (rest.startsWith('?')) {
        if (rest[1] === '1') value = true;
        else throw new SyntaxError('sfv: only ?1 booleans are supported');
        rest = rest.slice(2);
      } else {
        const token = TOKEN_RE.exec(rest);
        if (!token) throw new SyntaxError('sfv: invalid item');
        value = token[0];
        rest = rest.slice(token[0].length);
      }
    }
    if (rest.startsWith(';')) throw new SyntaxError('sfv: parameters are not supported');
    result.set(key, value);
    rest = rest.replace(/^[ \t]*/, '');
    if (rest === '') return result;
    if (!rest.startsWith(',')) throw new SyntaxError('sfv: expected comma');
    rest = rest.slice(1).replace(/^[ \t]*/, '');
    if (rest === '') throw new SyntaxError('sfv: trailing comma');
  }
}

/** @param {string} value */
export function serializeString(value) {
  for (const ch of value) {
    const code = ch.charCodeAt(0);
    if (code < 0x20 || code > 0x7e) throw new Error('sfv: string must be printable ASCII');
  }
  return `"${value.replace(/[\\"]/g, (c) => `\\${c}`)}"`;
}

/**
 * Заголовок `expo-signature` в формате, который проверяет expo-updates:
 * `sig` — обычный padded Base64 строкой SFV (не byte sequence, не base64url).
 * @param {{ sig: string, keyid: string, alg: string }} signature
 */
export function serializeExpoSignature({ sig, keyid, alg }) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(sig)) throw new Error('signature must be standard base64');
  return `sig=${serializeString(sig)}, keyid=${serializeString(keyid)}, alg=${serializeString(alg)}`;
}
