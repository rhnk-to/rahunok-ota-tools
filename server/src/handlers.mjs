// @ts-check
// Раздача подписанных OTA: только чтение Blob, без ключа, без генерации манифеста.
// Контракт — docs/deploy/ota-self-hosted-design.md, «Контракт Expo Updates SDK 58».

import {
  ASSET_CACHE_CONTROL,
  ASSET_HASH_RE,
  CHANNEL_RE,
  CONTAINERS,
  MANIFEST_COMMON_HEADERS,
  PROTOCOL_VERSION,
  RUNTIME_RE,
  SIGNATURE_ALG,
  assetBlobName,
  isPlatform,
  pointerPath,
} from '../../lib/contract.mjs';
import { parsePointer } from '../../lib/pointer.mjs';
import { parseDictionary } from '../../lib/sfv.mjs';
import { sha256Hex } from '../../lib/signing.mjs';

/**
 * @typedef {{
 *   status: number,
 *   headers: Record<string, string>,
 *   body?: Buffer | ReadableStream<Uint8Array>,
 *   outcome: string,
 * }} OtaResponse
 * @typedef {Pick<import('../../lib/blob.mjs').BlobClient, 'getBuffer' | 'getStream'>} BlobReader
 * @typedef {{ get(name: string): string | null }} HeaderReader
 */

/** @param {number} status @param {string} outcome @returns {OtaResponse} */
function bare(status, outcome) {
  return { status, headers: { ...MANIFEST_COMMON_HEADERS }, outcome };
}

/**
 * Accept: допускаем multipart/mixed (или шаблон). Отсутствие заголовка = любой тип.
 * @param {string | null} accept
 */
export function acceptsMultipart(accept) {
  if (accept === null || accept.trim() === '') return true;
  let specificity = 0;
  let quality = 0;
  for (const range of accept.split(',')) {
    const [type, ...params] = range.split(';').map((s) => s.trim().toLowerCase());
    const rank =
      type === 'multipart/mixed' ? 3 : type === 'multipart/*' ? 2 : type === '*/*' ? 1 : 0;
    if (!rank || rank < specificity) continue;
    const q = params.find((p) => p.startsWith('q='));
    const weight = q ? Number(q.slice(2)) : 1;
    const validWeight = weight >= 0 && weight <= 1 ? weight : 0;
    quality = rank === specificity ? Math.max(quality, validWeight) : validWeight;
    specificity = rank;
  }
  return quality > 0;
}

/**
 * @param {{ blob: BlobReader, channels: ReadonlySet<string> }} options
 */
export function createHandlers({ blob, channels }) {
  /**
   * GET /manifest
   * @param {HeaderReader} headers
   * @returns {Promise<OtaResponse>}
   */
  async function manifest(headers) {
    if (headers.get('expo-protocol-version') !== PROTOCOL_VERSION) {
      return bare(406, 'protocol-version');
    }
    if (!acceptsMultipart(headers.get('accept'))) return bare(406, 'accept');

    const platform = headers.get('expo-platform');
    const runtimeVersion = headers.get('expo-runtime-version');
    const channel = headers.get('expo-channel-name');
    if (!isPlatform(platform)) return bare(400, 'platform');
    if (!runtimeVersion || !RUNTIME_RE.test(runtimeVersion)) return bare(400, 'runtime');
    if (!channel || !CHANNEL_RE.test(channel)) return bare(400, 'channel');
    // Канал другого контура этим origin не обслуживается.
    if (!channels.has(channel)) return bare(404, 'foreign-channel');

    // Ответы только подписанные: клиент без ожидания подписи — не наша сборка.
    let expected;
    try {
      expected = parseDictionary(headers.get('expo-expect-signature') ?? '');
    } catch {
      return bare(400, 'expect-signature');
    }
    const keyid = expected.get('keyid');
    if (typeof keyid !== 'string' || expected.get('alg') !== SIGNATURE_ALG) {
      return bare(400, 'expect-signature');
    }

    const triple = { channel, runtimeVersion, platform };
    let pointerBlob;
    try {
      pointerBlob = await blob.getBuffer(CONTAINERS.manifests, pointerPath(triple));
    } catch {
      return bare(503, 'storage-pointer');
    }
    // Нет релиза для корректной тройки — штатное «обновлений нет».
    if (pointerBlob === null) return bare(204, 'no-release');

    let pointer;
    try {
      pointer = parsePointer(JSON.parse(pointerBlob.body.toString('utf8')), triple);
    } catch {
      return bare(500, 'pointer-invalid');
    }
    // Ключ сборки не совпадает с ключом релиза: неподписанного или чужого не отдаём.
    if (pointer.keyid !== keyid) return bare(404, 'keyid-mismatch');

    // Клиент уже на текущем OTA — no-op. Для директивы не применяется: rollback
    // выдаётся на каждый запрос, даже при current == embedded.
    if (pointer.kind === 'manifest' && headers.get('expo-current-update-id') === pointer.id) {
      return bare(204, 'up-to-date');
    }

    let response;
    try {
      response = await blob.getBuffer(CONTAINERS.manifests, pointer.responsePath);
    } catch {
      return bare(503, 'storage-response');
    }
    // Указатель ведёт на пропавший или изменённый объект — сбой origin, не «нет обновления».
    if (response === null) return bare(500, 'response-missing');
    if (sha256Hex(response.body) !== pointer.responseSha256) return bare(500, 'response-corrupt');

    return {
      status: 200,
      headers: { ...MANIFEST_COMMON_HEADERS, 'content-type': pointer.contentType },
      body: response.body,
      outcome: pointer.kind,
    };
  }

  /**
   * GET /assets/<sha256 base64url>
   * @param {string} hash
   * @returns {Promise<OtaResponse>}
   */
  async function asset(hash) {
    const noStore = { 'cache-control': 'no-store' };
    if (!ASSET_HASH_RE.test(hash)) return { status: 404, headers: noStore, outcome: 'bad-hash' };
    let found;
    try {
      found = await blob.getStream(CONTAINERS.assets, assetBlobName(hash));
    } catch {
      return { status: 503, headers: noStore, outcome: 'storage-asset' };
    }
    if (found === null) return { status: 404, headers: noStore, outcome: 'asset-missing' };
    if (!found.contentType) {
      await found.stream.cancel();
      return { status: 500, headers: noStore, outcome: 'asset-no-type' };
    }
    /** @type {Record<string, string>} */
    const headers = { 'content-type': found.contentType, 'cache-control': ASSET_CACHE_CONTROL };
    if (found.contentLength !== null) headers['content-length'] = String(found.contentLength);
    return { status: 200, headers, body: found.stream, outcome: 'asset' };
  }

  return { manifest, asset };
}
