// @ts-check
// Указатель current/<channel>/<runtime>/<platform>.json: какой готовый ответ раздавать.
// Пишет только Publish (CAS), читает сервер. Ответ по указателю неизменяем.

import {
  KEYID_RE,
  SHA256_HEX_RE,
  UUID_RE,
  assertTriple,
  isPlatform,
  responsePath,
} from './contract.mjs';
import { boundaryOf } from './multipart.mjs';

export const POINTER_SCHEMA = 'rahunok-ota-pointer/1';

/**
 * @typedef {{
 *   schema: typeof POINTER_SCHEMA,
 *   channel: string,
 *   runtimeVersion: string,
 *   platform: import('./contract.mjs').Platform,
 *   kind: 'manifest' | 'directive',
 *   id: string,
 *   time: string,
 *   keyid: string,
 *   responsePath: string,
 *   contentType: string,
 *   responseSha256: string,
 *   operationId: string,
 * }} Pointer
 */

/**
 * Строгая проверка указателя для ожидаемой тройки. Ошибка — повреждённое состояние
 * origin (5xx на сервере, остановка Publish), а не «обновления нет».
 * @param {unknown} value
 * @param {import('./contract.mjs').Triple} expected
 * @returns {Pointer}
 */
export function parsePointer(value, expected) {
  if (typeof value !== 'object' || value === null) throw new Error('pointer: not an object');
  const p = /** @type {Record<string, unknown>} */ (value);
  const keys = [
    'schema',
    'channel',
    'runtimeVersion',
    'platform',
    'kind',
    'id',
    'time',
    'keyid',
    'responsePath',
    'contentType',
    'responseSha256',
    'operationId',
  ];
  const extra = Object.keys(p).filter((key) => !keys.includes(key));
  if (extra.length) throw new Error(`pointer: unexpected fields ${extra.join(',')}`);
  if (p.schema !== POINTER_SCHEMA) throw new Error('pointer: schema');
  if (
    p.channel !== expected.channel ||
    p.runtimeVersion !== expected.runtimeVersion ||
    p.platform !== expected.platform ||
    !isPlatform(p.platform)
  ) {
    throw new Error('pointer: triple mismatch');
  }
  assertTriple(expected);
  if (p.kind !== 'manifest' && p.kind !== 'directive') throw new Error('pointer: kind');
  if (typeof p.id !== 'string' || !UUID_RE.test(p.id)) throw new Error('pointer: id');
  if (typeof p.operationId !== 'string' || !UUID_RE.test(p.operationId)) {
    throw new Error('pointer: operationId');
  }
  if (typeof p.time !== 'string' || new Date(p.time).toISOString() !== p.time) {
    throw new Error('pointer: time');
  }
  if (typeof p.keyid !== 'string' || !KEYID_RE.test(p.keyid)) throw new Error('pointer: keyid');
  if (p.responsePath !== responsePath(expected, p.id)) throw new Error('pointer: responsePath');
  if (typeof p.contentType !== 'string') throw new Error('pointer: contentType');
  boundaryOf(p.contentType);
  if (typeof p.responseSha256 !== 'string' || !SHA256_HEX_RE.test(p.responseSha256)) {
    throw new Error('pointer: responseSha256');
  }
  return /** @type {Pointer} */ (p);
}
