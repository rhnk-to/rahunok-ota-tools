// @ts-check
// Подтверждение владельца для одной попытки Release: запись в контейнере approvals,
// который Prepare не может писать. Gate, Sign и Publish сверяют её с прогоном ADO.

import {
  ENVIRONMENTS,
  OPERATIONS,
  SHA256_HEX_RE,
  UUID_RE,
  assertTriple,
  isEnvironment,
} from './contract.mjs';

export const APPROVAL_SCHEMA = 'rahunok-ota-approval/1';

/**
 * @typedef {{
 *   schema: typeof APPROVAL_SCHEMA,
 *   environment: import('./contract.mjs').EnvironmentName,
 *   buildId: string,
 *   checkSuiteId: string,
 *   releaseStageAttempt: number,
 *   appRef: string,
 *   appSha: string,
 *   toolsSha: string,
 *   prepareJobId: string,
 *   channel: string,
 *   runtimeVersion: string,
 *   platform: import('./contract.mjs').Platform,
 *   operation: import('./contract.mjs').Operation,
 *   descriptorSha256: string,
 *   approvedBy: string,
 *   approvedAt: string,
 * }} Approval
 */

const FIELDS = [
  'schema',
  'environment',
  'checkSuiteId',
  'buildId',
  'releaseStageAttempt',
  'appRef',
  'appSha',
  'toolsSha',
  'prepareJobId',
  'channel',
  'runtimeVersion',
  'platform',
  'operation',
  'descriptorSha256',
  'approvedBy',
  'approvedAt',
];

/** @param {unknown} value @returns {Approval} */
export function parseApproval(value) {
  if (typeof value !== 'object' || value === null) throw new Error('approval: not an object');
  const a = /** @type {Record<string, unknown>} */ (value);
  const extra = Object.keys(a).filter((key) => !FIELDS.includes(key));
  const missing = FIELDS.filter((key) => !(key in a));
  if (extra.length || missing.length) {
    throw new Error(`approval: fields mismatch (+${extra.join(',')} -${missing.join(',')})`);
  }
  /** @param {boolean} ok @param {string} what */
  const need = (ok, what) => {
    if (!ok) throw new Error(`approval: ${what}`);
  };
  need(a.schema === APPROVAL_SCHEMA, 'schema');
  need(isEnvironment(a.environment), 'environment');
  const env = ENVIRONMENTS[/** @type {import('./contract.mjs').EnvironmentName} */ (a.environment)];
  need(typeof a.buildId === 'string' && /^\d{1,12}$/.test(a.buildId), 'buildId');
  need(typeof a.checkSuiteId === 'string' && UUID_RE.test(a.checkSuiteId), 'checkSuiteId');
  need(
    Number.isInteger(a.releaseStageAttempt) && /** @type {number} */ (a.releaseStageAttempt) >= 1,
    'releaseStageAttempt',
  );
  need(a.appRef === env.branch, 'appRef is not the environment branch');
  need(typeof a.appSha === 'string' && /^[0-9a-f]{40}$/.test(a.appSha), 'appSha');
  need(typeof a.toolsSha === 'string' && /^[0-9a-f]{40}$/.test(a.toolsSha), 'toolsSha');
  need(typeof a.prepareJobId === 'string' && UUID_RE.test(a.prepareJobId), 'prepareJobId');
  need(a.channel === env.channel, 'channel');
  assertTriple(/** @type {import('./contract.mjs').Triple} */ (/** @type {unknown} */ (a)));
  need(OPERATIONS.includes(/** @type {never} */ (a.operation)), 'operation');
  need(
    typeof a.descriptorSha256 === 'string' && SHA256_HEX_RE.test(a.descriptorSha256),
    'descriptorSha256',
  );
  need(
    typeof a.approvedBy === 'string' && UUID_RE.test(a.approvedBy),
    'approvedBy must be an ADO identity ID',
  );
  need(
    typeof a.approvedAt === 'string' && new Date(a.approvedAt).toISOString() === a.approvedAt,
    'approvedAt',
  );
  return /** @type {Approval} */ (/** @type {unknown} */ (a));
}

/**
 * Совпадение дескриптора с подтверждением: тройка, операция, попытка Prepare, источник.
 * @param {Approval} approval
 * @param {import('./descriptor.mjs').Descriptor} descriptor
 * @param {string} descriptorSha256 SHA-256 hex байтов файла дескриптора
 * @returns {string[]} ошибки
 */
export function compareApprovalWithDescriptor(approval, descriptor, descriptorSha256) {
  /** @type {string[]} */
  const errors = [];
  /** @param {string} name @param {unknown} a @param {unknown} b */
  const same = (name, a, b) => {
    if (a !== b) errors.push(`${name}: approved ${String(a)}, got ${String(b)}`);
  };
  same('descriptorSha256', approval.descriptorSha256, descriptorSha256);
  same('environment', approval.environment, descriptor.environment);
  same('channel', approval.channel, descriptor.channel);
  same('runtimeVersion', approval.runtimeVersion, descriptor.runtimeVersion);
  same('platform', approval.platform, descriptor.platform);
  same('operation', approval.operation, descriptor.operation);
  same('buildId', approval.buildId, descriptor.source.buildId);
  same('prepareJobId', approval.prepareJobId, descriptor.source.prepareJobId);
  same('appRef', approval.appRef, descriptor.source.ref);
  same('appSha', approval.appSha, descriptor.source.sha);
  return errors;
}
