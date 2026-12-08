// @ts-check
// Контракт Expo Updates v1 (SDK 58) и раскладка Blob для собственного OTA-origin.
// Проект: docs/deploy/ota-self-hosted-design.md. Сервер, издатель и gate используют
// один модуль, чтобы пути и правила проверки не расходились.

export const PROTOCOL_VERSION = '1';
export const SFV_VERSION = '0';
export const SIGNATURE_ALG = 'rsa-v1_5-sha256';
export const PLATFORMS = /** @type {const} */ (['ios', 'android']);

/** runtimeVersion = fingerprint нативного слоя (SHA-1 hex). */
export const RUNTIME_RE = /^[a-f0-9]{40}$/;
export const CHANNEL_RE = /^[a-z][a-z0-9-]{0,62}$/;
/** SHA-256 в base64url без паддинга — 43 символа. */
export const ASSET_HASH_RE = /^[A-Za-z0-9_-]{43}$/;
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const KEYID_RE = /^[A-Za-z0-9._-]{1,64}$/;
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * Среды. Канал выбирает релиз; ветка — единственный ref приложения и tools repo
 * для этого контура (Branch control, docs/BRANCHING.md).
 */
export const ENVIRONMENTS = /** @type {const} */ ({
  staging: { channel: 'preview', appEnv: 'staging', branch: 'refs/heads/staging' },
  production: { channel: 'production', appEnv: 'production', branch: 'refs/heads/main' },
});

/** @typedef {keyof typeof ENVIRONMENTS} EnvironmentName */
/** @typedef {'ios' | 'android'} Platform */
/** @typedef {{ channel: string, runtimeVersion: string, platform: Platform }} Triple */

/**
 * Контейнеры OTA-аккаунта среды. Сервер читает только manifests и assets;
 * journal и approvals ему недоступны (RBAC в ota/infra).
 */
export const CONTAINERS = /** @type {const} */ ({
  manifests: 'manifests',
  assets: 'assets',
  journal: 'journal',
  approvals: 'approvals',
});

export const OPERATIONS = /** @type {const} */ (['publish', 'republish', 'rollback-embedded']);
/** @typedef {(typeof OPERATIONS)[number]} Operation */

/** @param {unknown} value @returns {value is EnvironmentName} */
export function isEnvironment(value) {
  return value === 'staging' || value === 'production';
}

/** @param {unknown} value @returns {value is Platform} */
export function isPlatform(value) {
  return value === 'ios' || value === 'android';
}

/** @param {Triple} triple */
export function assertTriple(triple) {
  if (!CHANNEL_RE.test(triple.channel)) throw new Error(`invalid channel: ${triple.channel}`);
  if (!RUNTIME_RE.test(triple.runtimeVersion)) {
    throw new Error(`invalid runtimeVersion: ${triple.runtimeVersion}`);
  }
  if (!isPlatform(triple.platform)) throw new Error(`invalid platform: ${triple.platform}`);
}

/** @param {Triple} t */
function tripleDir(t) {
  assertTriple(t);
  return `${t.channel}/${t.runtimeVersion}/${t.platform}`;
}

/** Указатель на текущий ответ тройки (контейнер manifests); пишется только CAS. */
export function pointerPath(/** @type {Triple} */ triple) {
  return `current/${tripleDir(triple)}.json`;
}

/** Неизменяемый готовый ответ (контейнер manifests). */
export function responsePath(/** @type {Triple} */ triple, /** @type {string} */ responseId) {
  if (!UUID_RE.test(responseId)) throw new Error(`invalid response id: ${responseId}`);
  return `responses/${tripleDir(triple)}/${responseId}.multipart`;
}

/** Ассет по SHA-256 содержимого (контейнер assets). */
export function assetBlobName(/** @type {string} */ hash) {
  if (!ASSET_HASH_RE.test(hash)) throw new Error(`invalid asset hash: ${hash}`);
  return hash;
}

/** Публичный URL ассета; вшивается в подписанный манифест и больше не меняется. */
export function assetUrl(/** @type {string} */ origin, /** @type {string} */ hash) {
  return `${origin}/assets/${assetBlobName(hash)}`;
}

/** Префикс журнала тройки (контейнер journal). */
export function journalPrefix(/** @type {Triple} */ triple) {
  return `${tripleDir(triple)}/`;
}

/**
 * Запись журнала: время операции в имени, чтобы проверка монотонности не читала тела.
 * @param {Triple} triple
 * @param {string} isoTime
 * @param {string} responseId
 * @param {'intent' | 'outcome'} stage
 */
export function journalName(triple, isoTime, responseId, stage) {
  if (!UUID_RE.test(responseId)) throw new Error(`invalid response id: ${responseId}`);
  return `${journalPrefix(triple)}${compactTime(isoTime)}-${responseId}.${stage}.json`;
}

const JOURNAL_NAME_RE = /(\d{8}T\d{9}Z)-[0-9a-f-]{36}\.(intent|outcome)\.json$/;

/** Время из имени записи журнала; null — не запись журнала. */
export function journalNameTime(/** @type {string} */ name) {
  const match = JOURNAL_NAME_RE.exec(name);
  if (!match) return null;
  const c = match[1];
  return `${c.slice(0, 4)}-${c.slice(4, 6)}-${c.slice(6, 8)}T${c.slice(9, 11)}:${c.slice(11, 13)}:${c.slice(13, 15)}.${c.slice(15, 18)}Z`;
}

/** 2026-12-08T10:11:12.345Z → 20261208T101112345Z */
function compactTime(/** @type {string} */ iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime()) || date.toISOString() !== iso) {
    throw new Error(`time must be canonical ISO 8601 UTC with milliseconds: ${iso}`);
  }
  return iso.replace(/[-:.]/g, '');
}

/** Запись подтверждения владельца (контейнер approvals). */
export function approvalBlobName(
  /** @type {EnvironmentName} */ environment,
  /** @type {string} */ buildId,
  /** @type {number} */ releaseStageAttempt,
) {
  if (!/^\d{1,12}$/.test(buildId)) throw new Error(`invalid buildId: ${buildId}`);
  if (!Number.isInteger(releaseStageAttempt) || releaseStageAttempt < 1) {
    throw new Error(`invalid release stage attempt: ${releaseStageAttempt}`);
  }
  return `${environment}/${buildId}/release-${releaseStageAttempt}.json`;
}

/**
 * Типы ассетов, которые издатель разрешает. Неизвестное расширение — ошибка Prepare,
 * а не application/octet-stream: тип входит в подписанный манифест.
 */
export const ASSET_CONTENT_TYPES = /** @type {Readonly<Record<string, string>>} */ ({
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  bmp: 'image/bmp',
  svg: 'image/svg+xml',
  ttf: 'font/ttf',
  otf: 'font/otf',
  woff: 'font/woff',
  woff2: 'font/woff2',
  json: 'application/json',
  mp3: 'audio/mpeg',
  wav: 'audio/wav',
  mp4: 'video/mp4',
  lottie: 'application/zip',
  html: 'text/html',
  txt: 'text/plain',
  // Данные приложения, которые Metro отдаёт как ассеты (справочники, сертификаты ДПС).
  dat: 'application/octet-stream',
  cer: 'application/pkix-cert',
});
export const LAUNCH_ASSET_CONTENT_TYPE = 'application/javascript';

/** Заголовки, общие для всех ответов /manifest (200 и 204). */
export const MANIFEST_COMMON_HEADERS = /** @type {const} */ ({
  'expo-protocol-version': PROTOCOL_VERSION,
  'expo-sfv-version': SFV_VERSION,
  'expo-manifest-filters': '',
  'expo-server-defined-headers': '',
  'cache-control': 'private, no-store',
});

export const ASSET_CACHE_CONTROL = 'public, max-age=31536000, immutable';
