// @ts-check
// Метаданные артефакта Sign → Publish. Publish доверяет им только после пересчёта:
// хэш ответа, подпись сертификатом реестра и точные байты JSON из дескриптора.

import { KEYID_RE, SHA256_HEX_RE, UUID_RE, assertTriple, isEnvironment } from './contract.mjs';
import { boundaryOf } from './multipart.mjs';
import { VAULT_KEY_ID_RE } from './signing.mjs';

export const SIGNED_SCHEMA = 'rahunok-ota-signed/2';

/**
 * @typedef {{
 *   schema: typeof SIGNED_SCHEMA,
 *   environment: import('./contract.mjs').EnvironmentName,
 *   channel: string,
 *   runtimeVersion: string,
 *   platform: import('./contract.mjs').Platform,
 *   kind: 'manifest' | 'directive',
 *   id: string,
 *   time: string,
 *   keyid: string,
 *   vaultKeyId: string,
 *   contentType: string,
 *   responseSha256: string,
 *   partSha256: string,
 *   operationId: string,
 *   descriptorSha256: string,
 *   requestSerial: number,
 *   buildId: string,
 *   prepareJobId: string,
 *   releaseStageAttempt: number,
 * }} SignedMetadata
 */

/** @param {unknown} value @returns {SignedMetadata} */
export function parseSigned(value) {
  if (typeof value !== 'object' || value === null) throw new Error('signed: not an object');
  const s = /** @type {Record<string, unknown>} */ (value);
  /** @param {boolean} ok @param {string} what */
  const need = (ok, what) => {
    if (!ok) throw new Error(`signed: ${what}`);
  };
  need(s.schema === SIGNED_SCHEMA, 'schema');
  need(isEnvironment(s.environment), 'environment');
  assertTriple(/** @type {import('./contract.mjs').Triple} */ (/** @type {unknown} */ (s)));
  need(s.kind === 'manifest' || s.kind === 'directive', 'kind');
  for (const field of ['id', 'operationId', 'prepareJobId']) {
    need(typeof s[field] === 'string' && UUID_RE.test(/** @type {string} */ (s[field])), field);
  }
  need(typeof s.time === 'string' && new Date(s.time).toISOString() === s.time, 'time');
  need(typeof s.keyid === 'string' && KEYID_RE.test(s.keyid), 'keyid');
  need(typeof s.vaultKeyId === 'string' && VAULT_KEY_ID_RE.test(s.vaultKeyId), 'vaultKeyId');
  need(typeof s.contentType === 'string', 'contentType');
  boundaryOf(/** @type {string} */ (s.contentType));
  for (const field of ['responseSha256', 'partSha256', 'descriptorSha256']) {
    need(
      typeof s[field] === 'string' && SHA256_HEX_RE.test(/** @type {string} */ (s[field])),
      field,
    );
  }
  need(
    typeof s.requestSerial === 'number' &&
      Number.isSafeInteger(s.requestSerial) &&
      s.requestSerial > 0,
    'requestSerial',
  );
  need(typeof s.buildId === 'string' && /^\d{1,12}$/.test(s.buildId), 'buildId');
  need(Number.isInteger(s.releaseStageAttempt), 'releaseStageAttempt');
  return /** @type {SignedMetadata} */ (/** @type {unknown} */ (s));
}
