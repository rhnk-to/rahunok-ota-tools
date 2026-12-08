// @ts-check
// Доверенный реестр ключей (ведёт владелец в tools repo): тройка → keyid Expo, версия
// неэкспортируемого ключа Key Vault, публичный сертификат и его отпечатки.
// Уникальность ключа на тройку — по SPKI, не по X.509 (перевыпуск с ReuseKeyOnRenewal).

import { readFile } from 'node:fs/promises';
import { dirname, resolve, sep } from 'node:path';
import { X509Certificate } from 'node:crypto';

import { ENVIRONMENTS, KEYID_RE, SHA256_HEX_RE, assertTriple, isEnvironment } from './contract.mjs';
import { VAULT_KEY_ID_RE, certificateSha256, spkiSha256 } from './signing.mjs';

export const REGISTRY_SCHEMA = 'rahunok-ota-registry/1';
const CODE_SIGNING_EKU = '1.3.6.1.5.5.7.3.3';
const DAY_MS = 24 * 60 * 60 * 1000;
export const EXPIRY_WARNING_DAYS = 90;

/**
 * @typedef {{
 *   origin: string,
 *   storageAccountUrl: string,
 *   ado: import('./provenance.mjs').AdoPolicy,
 * }} EnvironmentConfig
 * @typedef {{
 *   environment: import('./contract.mjs').EnvironmentName,
 *   channel: string,
 *   runtimeVersion: string,
 *   platform: import('./contract.mjs').Platform,
 *   keyid: string,
 *   vaultKeyId: string,
 *   certificate: string,
 *   certificateSha256: string,
 *   spkiSha256: string,
 *   notAfter: string,
 *   nativeArtifact: string,
 * }} KeyEntry
 * @typedef {KeyEntry & { x509: X509Certificate }} LoadedKey
 * @typedef {{
 *   environments: Record<import('./contract.mjs').EnvironmentName, EnvironmentConfig>,
 *   keys: LoadedKey[],
 * }} Registry
 */

/** @param {boolean} ok @param {string} what */
function need(ok, what) {
  if (!ok) throw new Error(`registry: ${what}`);
}

/**
 * Загрузить и проверить реестр. Сертификаты — файлы рядом с registry.json.
 * @param {string} registryPath
 * @returns {Promise<Registry>}
 */
export async function loadRegistry(registryPath) {
  const root = dirname(resolve(registryPath));
  const raw = /** @type {Record<string, unknown>} */ (
    JSON.parse(await readFile(registryPath, 'utf8'))
  );
  need(raw.schema === REGISTRY_SCHEMA, 'schema');
  need(typeof raw.environments === 'object' && raw.environments !== null, 'environments');
  const envs = /** @type {Record<string, Record<string, unknown>>} */ (raw.environments);
  for (const name of Object.keys(ENVIRONMENTS)) {
    const e = envs[name];
    need(typeof e === 'object' && e !== null, `environments.${name}`);
    need(
      typeof e.origin === 'string' && /^https:\/\/[a-z0-9.-]+$/.test(e.origin),
      `environments.${name}.origin must be https://host without path`,
    );
    need(
      typeof e.storageAccountUrl === 'string' &&
        /^https:\/\/[a-z0-9]{3,24}\.blob\.core\.windows\.net$/.test(e.storageAccountUrl),
      `environments.${name}.storageAccountUrl`,
    );
    const ado = /** @type {Record<string, unknown>} */ (e.ado ?? {});
    need(typeof ado.organizationUrl === 'string', `environments.${name}.ado.organizationUrl`);
    need(typeof ado.project === 'string', `environments.${name}.ado.project`);
    need(Number.isInteger(ado.pipelineId), `environments.${name}.ado.pipelineId`);
    need(typeof ado.appRepository === 'string', `environments.${name}.ado.appRepository`);
    need(typeof ado.toolsRepository === 'string', `environments.${name}.ado.toolsRepository`);
    need(typeof ado.githubConnectionId === 'string', `environments.${name}.ado.githubConnectionId`);
    need(typeof ado.callerSha256 === 'string', `environments.${name}.ado.callerSha256`);
    need(Array.isArray(ado.approverIds), `environments.${name}.ado.approverIds`);
    need(Array.isArray(ado.approvalChecks), `environments.${name}.ado.approvalChecks`);
  }
  need(Array.isArray(raw.keys), 'keys');
  /** @type {LoadedKey[]} */
  const keys = [];
  for (const [i, value] of /** @type {unknown[]} */ (raw.keys).entries()) {
    keys.push(await loadKey(root, value, `keys[${i}]`));
  }
  checkUniqueness(keys);
  return {
    environments: /** @type {Registry['environments']} */ (/** @type {unknown} */ (envs)),
    keys,
  };
}

// Node exposes Extended Key Usage, but not the KeyUsage BIT STRING (2.5.29.15).
/** @param {Buffer} der */
function hasDigitalSignatureUsage(der) {
  /** @param {number} start @param {number} limit */
  function* elements(start, limit) {
    while (start < limit) {
      const tag = der[start++];
      let length = der[start++];
      if (length & 0x80) {
        const bytes = length & 0x7f;
        if (bytes < 1 || bytes > 4 || start + bytes > limit) throw new Error('invalid DER length');
        length = der.readUIntBE(start, bytes);
        start += bytes;
      }
      const end = start + length;
      if (!Number.isFinite(end) || end > limit) throw new Error('invalid DER element');
      yield { tag, start, end };
      start = end;
    }
  }
  const [cert] = elements(0, der.length);
  const [tbs] = elements(cert.start, cert.end);
  const wrapper = [...elements(tbs.start, tbs.end)].find(({ tag }) => tag === 0xa3);
  if (!wrapper) return false;
  const [extensions] = elements(wrapper.start, wrapper.end);
  for (const extension of elements(extensions.start, extensions.end)) {
    const [oid, value, criticalValue] = elements(extension.start, extension.end);
    if (oid.tag !== 6 || oid.end - oid.start !== 3 || der.readUIntBE(oid.start, 3) !== 0x551d0f)
      continue;
    const octets = value.tag === 1 ? criticalValue : value;
    if (octets?.tag !== 4) return false;
    const [bits] = elements(octets.start, octets.end);
    return bits?.tag === 3 && bits.end - bits.start >= 2 && Boolean(der[bits.start + 1] & 0x80);
  }
  return false;
}

/** @param {string} root @param {unknown} value @param {string} at @returns {Promise<LoadedKey>} */
async function loadKey(root, value, at) {
  need(typeof value === 'object' && value !== null, at);
  const k = /** @type {Record<string, unknown>} */ (value);
  need(isEnvironment(k.environment), `${at}.environment`);
  const env = ENVIRONMENTS[/** @type {import('./contract.mjs').EnvironmentName} */ (k.environment)];
  need(k.channel === env.channel, `${at}.channel`);
  assertTriple(/** @type {import('./contract.mjs').Triple} */ (/** @type {unknown} */ (k)));
  need(typeof k.keyid === 'string' && KEYID_RE.test(k.keyid), `${at}.keyid`);
  need(typeof k.vaultKeyId === 'string' && VAULT_KEY_ID_RE.test(k.vaultKeyId), `${at}.vaultKeyId`);
  need(typeof k.nativeArtifact === 'string' && k.nativeArtifact.length > 0, `${at}.nativeArtifact`);
  need(typeof k.certificate === 'string', `${at}.certificate`);
  const certPath = resolve(root, /** @type {string} */ (k.certificate));
  need(certPath.startsWith(root + sep), `${at}.certificate must stay inside the registry`);
  const x509 = new X509Certificate(await readFile(certPath));
  need(
    typeof k.certificateSha256 === 'string' &&
      SHA256_HEX_RE.test(k.certificateSha256) &&
      k.certificateSha256 === certificateSha256(x509),
    `${at}.certificateSha256 does not match the certificate`,
  );
  need(
    typeof k.spkiSha256 === 'string' && k.spkiSha256 === spkiSha256(x509),
    `${at}.spkiSha256 does not match the certificate`,
  );
  need(
    typeof k.notAfter === 'string' && Date.parse(k.notAfter) === Date.parse(x509.validTo),
    `${at}.notAfter does not match the certificate`,
  );
  need(
    (x509.keyUsage ?? []).includes(CODE_SIGNING_EKU),
    `${at}: certificate lacks EKU Code Signing`,
  );
  need(hasDigitalSignatureUsage(x509.raw), `${at}: certificate lacks KeyUsage DigitalSignature`);
  need(
    x509.subject === x509.issuer && x509.verify(x509.publicKey),
    `${at}: certificate is not self-signed`,
  );
  const publicKey = x509.publicKey;
  need(publicKey.asymmetricKeyType === 'rsa', `${at}: certificate key must be RSA`);
  need(
    (publicKey.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048,
    `${at}: RSA key must be at least 2048 bits`,
  );
  return /** @type {LoadedKey} */ ({ ...k, x509 });
}

/** @param {LoadedKey[]} keys */
function checkUniqueness(keys) {
  /** @type {Map<string, string>} */
  const spkiOwner = new Map();
  /** @type {Map<string, string>} */
  const keyidOwner = new Map();
  /** @type {Set<string>} */
  const triples = new Set();
  for (const key of keys) {
    const triple = `${key.channel}/${key.runtimeVersion}/${key.platform}`;
    need(!triples.has(triple), `duplicate entry for ${triple}`);
    triples.add(triple);
    const spkiTriple = spkiOwner.get(key.spkiSha256);
    need(spkiTriple === undefined, `key (SPKI) of ${triple} is already used by ${spkiTriple}`);
    spkiOwner.set(key.spkiSha256, triple);
    const keyidTriple = keyidOwner.get(key.keyid);
    need(keyidTriple === undefined, `keyid ${key.keyid} is already used by ${keyidTriple}`);
    keyidOwner.set(key.keyid, triple);
  }
}

/**
 * Ключ точной тройки, годный для подписи сейчас. Соседний runtime или платформа не
 * подставляются: replay между тройками блокирует именно отдельный ключ.
 * @param {Registry} registry
 * @param {import('./contract.mjs').EnvironmentName} environment
 * @param {import('./contract.mjs').Triple} triple
 * @param {number} [now]
 * @returns {{ key: LoadedKey, warnings: string[] }}
 */
export function keyFor(registry, environment, triple, now = Date.now()) {
  const matches = registry.keys.filter(
    (k) =>
      k.environment === environment &&
      k.channel === triple.channel &&
      k.runtimeVersion === triple.runtimeVersion &&
      k.platform === triple.platform,
  );
  need(matches.length === 1, `no registered key for ${environment} ${JSON.stringify(triple)}`);
  const key = matches[0];
  need(Date.parse(key.x509.validFrom) <= now, `certificate of ${key.keyid} is not yet valid`);
  const left = Date.parse(key.notAfter) - now;
  need(
    left > DAY_MS,
    `certificate of ${key.keyid} expires ${key.notAfter}: clients will reject new responses`,
  );
  /** @type {string[]} */
  const warnings = [];
  if (left < EXPIRY_WARNING_DAYS * DAY_MS) {
    warnings.push(`certificate ${key.keyid} expires ${key.notAfter}: plan a new native line`);
  }
  return { key, warnings };
}
