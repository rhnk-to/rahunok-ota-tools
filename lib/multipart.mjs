// @ts-check
// multipart/mixed для ответа /manifest. Ответ собирается один раз при подписи и хранится
// байт в байт: сервер не сериализует JSON и не трогает границы.

import { randomBytes } from 'node:crypto';

const CRLF = '\r\n';

/** @typedef {{ headers: Map<string, string>, body: Buffer }} Part */

export function newBoundary() {
  return `rahunok-ota-${randomBytes(16).toString('hex')}`;
}

/**
 * @param {{ boundary: string, parts: { headers: [string, string][], body: Buffer }[] }} input
 * @returns {{ body: Buffer, contentType: string }}
 */
export function buildMultipart({ boundary, parts }) {
  if (!/^[A-Za-z0-9'()+_,\-./:=?]{1,70}$/.test(boundary)) throw new Error('invalid boundary');
  /** @type {Buffer[]} */
  const chunks = [];
  const delimiter = Buffer.from(`--${boundary}`);
  for (const part of parts) {
    if (part.body.includes(delimiter)) throw new Error('boundary occurs in part body');
    let head = `--${boundary}${CRLF}`;
    for (const [name, value] of part.headers) {
      if (/[\r\n]/.test(name) || /[\r\n]/.test(value)) throw new Error('header injection');
      head += `${name}: ${value}${CRLF}`;
    }
    chunks.push(Buffer.from(head + CRLF), part.body, Buffer.from(CRLF));
  }
  chunks.push(Buffer.from(`--${boundary}--${CRLF}`));
  return { body: Buffer.concat(chunks), contentType: `multipart/mixed; boundary=${boundary}` };
}

/** @param {string} contentType */
export function boundaryOf(contentType) {
  const match = /^multipart\/mixed;\s*boundary=("?)([^";]+)\1\s*$/i.exec(contentType);
  if (!match) throw new Error('not a multipart/mixed content type with boundary');
  return match[2];
}

/**
 * Строгий разбор нашего же формата: без преамбулы и эпилога, CRLF везде.
 * @param {Buffer} body
 * @param {string} contentType
 * @returns {Part[]}
 */
export function parseMultipart(body, contentType) {
  const boundary = boundaryOf(contentType);
  const open = Buffer.from(`--${boundary}${CRLF}`);
  const next = Buffer.from(`${CRLF}--${boundary}`);
  const closeTail = Buffer.from(`--${CRLF}`);
  if (!body.subarray(0, open.length).equals(open))
    throw new Error('multipart: missing opening boundary');
  /** @type {Part[]} */
  const parts = [];
  let offset = open.length;
  for (;;) {
    const headEnd = body.indexOf(`${CRLF}${CRLF}`, offset);
    if (headEnd < 0) throw new Error('multipart: unterminated headers');
    /** @type {Map<string, string>} */
    const headers = new Map();
    for (const line of body.subarray(offset, headEnd).toString('utf8').split(CRLF)) {
      const colon = line.indexOf(':');
      if (colon <= 0) throw new Error('multipart: bad header line');
      const name = line.slice(0, colon).trim().toLowerCase();
      if (headers.has(name)) throw new Error(`multipart: duplicate header ${name}`);
      headers.set(name, line.slice(colon + 1).trim());
    }
    const bodyStart = headEnd + 4;
    const end = body.indexOf(next, bodyStart);
    if (end < 0) throw new Error('multipart: missing closing boundary');
    parts.push({ headers, body: body.subarray(bodyStart, end) });
    offset = end + next.length;
    if (body.subarray(offset).equals(closeTail)) return parts;
    if (!body.subarray(offset, offset + 2).equals(Buffer.from(CRLF))) {
      throw new Error('multipart: garbage after boundary');
    }
    offset += 2;
  }
}

/** Имя part из `Content-Disposition: form-data; name="manifest"`. */
export function partName(/** @type {Part} */ part) {
  const disposition = part.headers.get('content-disposition') ?? '';
  const match = /^form-data;\s*name="([a-z]+)"$/.exec(disposition);
  return match ? match[1] : null;
}
