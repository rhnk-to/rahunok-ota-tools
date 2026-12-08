// @ts-check
// Дескриптор Prepare: что экспортировано, откуда и с какими хэшами. Sign и Publish
// сверяют его SHA-256 с выходом доверенного шага Prepare и байтами артефакта ADO.

import {
  ASSET_CONTENT_TYPES,
  ENVIRONMENTS,
  LAUNCH_ASSET_CONTENT_TYPE,
  OPERATIONS,
  SHA256_HEX_RE,
  UUID_RE,
  assertTriple,
  isEnvironment,
} from './contract.mjs';

export const DESCRIPTOR_SCHEMA = 'rahunok-ota-descriptor/1';

const B64URL_SHA256_RE = /^[A-Za-z0-9_-]{43}$/;
const MD5_RE = /^[0-9a-f]{32}$/;
const PATH_RE = /^(?!.*\.\.)[A-Za-z0-9_\-./@]+$/;

/**
 * @typedef {{ path: string, sha256: string, md5: string, size: number, contentType: string }} FileEntry
 * @typedef {FileEntry & { ext: string }} AssetEntry
 * @typedef {{
 *   schema: typeof DESCRIPTOR_SCHEMA,
 *   operation: import('./contract.mjs').Operation,
 *   environment: import('./contract.mjs').EnvironmentName,
 *   channel: string,
 *   runtimeVersion: string,
 *   platform: import('./contract.mjs').Platform,
 *   certificateSha256: string,
 *   source: { repository: string, ref: string, sha: string, buildId: string, prepareJobId: string },
 *   republishOf: { buildId: string, prepareJobId: string, publishJobId: string, descriptorSha256: string } | null,
 *   expoClient: Record<string, unknown> | null,
 *   launchAsset: FileEntry | null,
 *   assets: AssetEntry[],
 * }} Descriptor
 */

/** @param {boolean} ok @param {string} what */
function need(ok, what) {
  if (!ok) throw new Error(`descriptor: ${what}`);
}

/** @param {unknown} value @param {string} what */
function file(value, what) {
  need(typeof value === 'object' && value !== null, what);
  const f = /** @type {Record<string, unknown>} */ (value);
  need(typeof f.path === 'string' && PATH_RE.test(f.path), `${what}.path`);
  need(typeof f.sha256 === 'string' && B64URL_SHA256_RE.test(f.sha256), `${what}.sha256`);
  need(typeof f.md5 === 'string' && MD5_RE.test(f.md5), `${what}.md5`);
  need(Number.isSafeInteger(f.size) && /** @type {number} */ (f.size) > 0, `${what}.size`);
  need(typeof f.contentType === 'string', `${what}.contentType`);
  return f;
}

/**
 * Строгий разбор. Тип ассета выводится из расширения по закрытому списку и должен
 * совпасть с заявленным; ключ ассета — md5 файла (имя в assets/ экспорта Metro).
 * @param {unknown} value
 * @returns {Descriptor}
 */
export function parseDescriptor(value) {
  need(typeof value === 'object' && value !== null, 'not an object');
  const d = /** @type {Record<string, unknown>} */ (value);
  need(d.schema === DESCRIPTOR_SCHEMA, 'schema');
  need(OPERATIONS.includes(/** @type {never} */ (d.operation)), 'operation');
  need(isEnvironment(d.environment), 'environment');
  const env = ENVIRONMENTS[/** @type {import('./contract.mjs').EnvironmentName} */ (d.environment)];
  need(d.channel === env.channel, 'channel does not belong to environment');
  assertTriple(/** @type {import('./contract.mjs').Triple} */ (/** @type {unknown} */ (d)));
  need(
    typeof d.certificateSha256 === 'string' && SHA256_HEX_RE.test(d.certificateSha256),
    'certificateSha256',
  );

  need(typeof d.source === 'object' && d.source !== null, 'source');
  const s = /** @type {Record<string, unknown>} */ (d.source);
  need(typeof s.repository === 'string' && s.repository.length > 0, 'source.repository');
  need(s.ref === env.branch, 'source.ref is not the environment branch');
  need(typeof s.sha === 'string' && /^[0-9a-f]{40}$/.test(s.sha), 'source.sha');
  need(typeof s.buildId === 'string' && /^\d{1,12}$/.test(s.buildId), 'source.buildId');
  need(typeof s.prepareJobId === 'string' && UUID_RE.test(s.prepareJobId), 'source.prepareJobId');

  if (d.operation === 'rollback-embedded') {
    need(d.expoClient === null && d.launchAsset === null, 'rollback carries no payload');
    need(Array.isArray(d.assets) && d.assets.length === 0, 'rollback carries no assets');
    need(d.republishOf === null, 'rollback is not a republish');
    return /** @type {Descriptor} */ (/** @type {unknown} */ (d));
  }

  if (d.operation === 'republish') {
    need(typeof d.republishOf === 'object' && d.republishOf !== null, 'republishOf');
    const r = /** @type {Record<string, unknown>} */ (d.republishOf);
    need(typeof r.buildId === 'string' && /^\d{1,12}$/.test(r.buildId), 'republishOf.buildId');
    need(r.buildId !== s.buildId, 'republishOf must reference an earlier run');
    need(
      typeof r.prepareJobId === 'string' && UUID_RE.test(r.prepareJobId),
      'republishOf.prepareJobId',
    );
    need(
      typeof r.publishJobId === 'string' && UUID_RE.test(r.publishJobId),
      'republishOf.publishJobId',
    );
    need(
      typeof r.descriptorSha256 === 'string' && SHA256_HEX_RE.test(r.descriptorSha256),
      'republishOf.descriptorSha256',
    );
  } else {
    need(d.republishOf === null, 'republishOf only for republish');
  }

  need(typeof d.expoClient === 'object' && d.expoClient !== null, 'expoClient');
  const launch = file(d.launchAsset, 'launchAsset');
  need(launch.contentType === LAUNCH_ASSET_CONTENT_TYPE, 'launchAsset.contentType');
  need(Array.isArray(d.assets), 'assets');
  const seen = new Set([launch.path]);
  for (const [i, raw] of /** @type {unknown[]} */ (d.assets).entries()) {
    const a = file(raw, `assets[${i}]`);
    need(typeof a.ext === 'string' && /^[a-z0-9]{1,8}$/.test(a.ext), `assets[${i}].ext`);
    need(
      ASSET_CONTENT_TYPES[/** @type {string} */ (a.ext)] === a.contentType,
      `assets[${i}].contentType`,
    );
    need(a.path === `assets/${a.md5}`, `assets[${i}].path must be assets/<md5>`);
    need(!seen.has(/** @type {string} */ (a.path)), `assets[${i}] duplicate`);
    seen.add(/** @type {string} */ (a.path));
  }
  return /** @type {Descriptor} */ (/** @type {unknown} */ (d));
}
