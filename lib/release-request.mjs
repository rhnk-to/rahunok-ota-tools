// @ts-check
import {
  KEYID_RE,
  OPERATIONS,
  RUNTIME_RE,
  UUID_RE,
  ENVIRONMENTS,
  isPlatform,
} from './contract.mjs';

/**
 * @typedef {{ buildId: string, prepareJobId: string, publishJobId: string }} RepublishSource
 * @typedef {{ serial: number, expectRuntime: string, keyid: string } & (
 *   { operation: 'publish' | 'rollback-embedded' } |
 *   { operation: 'republish', source: RepublishSource }
 * )} ReleaseRequest
 * @typedef {Partial<Record<import('./contract.mjs').Platform, ReleaseRequest>>} ReleaseRequests
 */

/** @param {unknown} value @param {string} where */
function object(value, where) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`release request ${where}: expected an object`);
  }
  return /** @type {Record<string, unknown>} */ (value);
}

/** @param {Record<string, unknown>} value @param {string[]} fields @param {string} where */
function fieldsMatch(value, fields, where) {
  if (
    Object.keys(value).length !== fields.length ||
    fields.some((field) => !Object.hasOwn(value, field))
  ) {
    throw new Error(`release request ${where}: expected fields ${fields.join(', ')}`);
  }
}

/** @param {unknown} value @param {import('./contract.mjs').EnvironmentName} environment @returns {ReleaseRequests} */
export function parseReleaseRequests(value, environment) {
  /** @type {ReleaseRequests} */
  const result = {};
  for (const [platform, raw] of Object.entries(object(value, 'file'))) {
    if (!isPlatform(platform)) throw new Error(`release request: invalid platform ${platform}`);
    const entry = object(raw, platform);
    const { serial, expectRuntime, keyid, operation } = entry;
    const fields = ['serial', 'expectRuntime', 'keyid', 'operation'];
    if (operation === 'republish') fields.push('source');
    fieldsMatch(entry, fields, platform);
    if (typeof serial !== 'number' || !Number.isSafeInteger(serial) || serial < 1)
      throw new Error(`release request ${platform}: serial must be a positive safe integer`);
    if (typeof expectRuntime !== 'string' || !RUNTIME_RE.test(expectRuntime))
      throw new Error(`release request ${platform}: invalid expectRuntime`);
    const prefix = `${ENVIRONMENTS[environment].channel}-${platform}-`;
    if (
      typeof keyid !== 'string' ||
      !KEYID_RE.test(keyid) ||
      !keyid.startsWith(prefix) ||
      !/^[a-z0-9-]+$/.test(keyid.slice(prefix.length))
    )
      throw new Error(`release request ${platform}: invalid keyid for ${prefix}`);
    if (operation !== 'republish') {
      if (operation !== 'publish' && operation !== 'rollback-embedded')
        throw new Error(`release request ${platform}: operation must be ${OPERATIONS.join(', ')}`);
      result[platform] = { serial, expectRuntime, keyid, operation };
      continue;
    }
    const source = object(entry.source, `${platform}.source`);
    fieldsMatch(source, ['buildId', 'prepareJobId', 'publishJobId'], `${platform}.source`);
    const { buildId, prepareJobId, publishJobId } = source;
    if (
      typeof buildId !== 'string' ||
      !/^[1-9]\d{0,11}$/.test(buildId) ||
      typeof prepareJobId !== 'string' ||
      !UUID_RE.test(prepareJobId) ||
      typeof publishJobId !== 'string' ||
      !UUID_RE.test(publishJobId)
    ) {
      throw new Error(`release request ${platform}: invalid republish source IDs`);
    }
    result[platform] = {
      serial,
      expectRuntime,
      keyid,
      operation,
      source: { buildId, prepareJobId, publishJobId },
    };
  }
  return result;
}

/** @param {import('./contract.mjs').EnvironmentName} environment */
export function requestPath(environment) {
  return `ota-release/${environment}.json`;
}
