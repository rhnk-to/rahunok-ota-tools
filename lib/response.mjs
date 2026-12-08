// @ts-check
// Готовый ответ /manifest: JSON сериализуется один раз, подписываются его точные байты,
// результат (MIME-байты + Content-Type) хранится и раздаётся без изменений.

import { LAUNCH_ASSET_CONTENT_TYPE, SIGNATURE_ALG, assetUrl } from './contract.mjs';
import { buildMultipart, newBoundary, parseMultipart, partName } from './multipart.mjs';
import { parseDictionary } from './sfv.mjs';
import { signPart, verifyPart } from './signing.mjs';

/**
 * @typedef {'manifest' | 'directive'} ResponseKind
 * @typedef {{ hash: string, key: string, contentType: string, url: string, fileExtension?: string }} ManifestAsset
 * @typedef {{
 *   id: string,
 *   createdAt: string,
 *   runtimeVersion: string,
 *   launchAsset: ManifestAsset,
 *   assets: ManifestAsset[],
 *   metadata: Record<string, string>,
 *   extra: { expoClient: Record<string, unknown> },
 * }} Manifest
 */

/**
 * Манифест из проверенного дескриптора. `key` — md5 файла (как в экспорте Metro и
 * embedded-манифесте), `hash` — SHA-256 base64url, URL — по хэшу на origin среды.
 * @param {import('./descriptor.mjs').Descriptor} descriptor
 * @param {{ id: string, createdAt: string, origin: string }} options
 * @returns {Manifest}
 */
export function manifestFromDescriptor(descriptor, { id, createdAt, origin }) {
  const launch = descriptor.launchAsset;
  if (!launch || !descriptor.expoClient) throw new Error('descriptor has no payload');
  return {
    id,
    createdAt,
    runtimeVersion: descriptor.runtimeVersion,
    launchAsset: {
      hash: launch.sha256,
      key: launch.md5,
      contentType: LAUNCH_ASSET_CONTENT_TYPE,
      url: assetUrl(origin, launch.sha256),
    },
    assets: descriptor.assets.map((a) => ({
      hash: a.sha256,
      key: a.md5,
      contentType: a.contentType,
      fileExtension: `.${a.ext}`,
      url: assetUrl(origin, a.sha256),
    })),
    metadata: {},
    extra: { expoClient: descriptor.expoClient },
  };
}

/** @param {string} commitTime */
export function rollbackDirective(commitTime) {
  return { type: 'rollBackToEmbedded', parameters: { commitTime } };
}

/**
 * @param {{ kind: ResponseKind, json: unknown, signer: import('./signing.mjs').Signer, keyid: string }} input
 * @returns {Promise<{ body: Buffer, contentType: string, partBody: Buffer }>}
 */
export async function buildSignedResponse({ kind, json, signer, keyid }) {
  const partBody = Buffer.from(JSON.stringify(json), 'utf8');
  const signature = await signPart(signer, partBody, keyid);
  const { body, contentType } = buildMultipart({
    boundary: newBoundary(),
    parts: [
      {
        headers: [
          ['Content-Disposition', `form-data; name="${kind}"`],
          ['Content-Type', 'application/json; charset=utf-8'],
          ['expo-signature', signature],
        ],
        body: partBody,
      },
    ],
  });
  return { body, contentType, partBody };
}

/**
 * Проверка готового ответа так, как его увидит клиент: ровно одна part нужного имени,
 * JSON, подпись `rsa-v1_5-sha256` с ожидаемым keyid проверяется сертификатом тройки.
 * @param {{ body: Buffer, contentType: string, kind: ResponseKind, keyid: string, certificate: import('node:crypto').X509Certificate }} input
 * @returns {{ json: Record<string, unknown>, partBody: Buffer }}
 */
export function verifySignedResponse({ body, contentType, kind, keyid, certificate }) {
  const parts = parseMultipart(body, contentType);
  if (parts.length !== 1)
    throw new Error(`response must have exactly one part, got ${parts.length}`);
  const [part] = parts;
  if (partName(part) !== kind) throw new Error(`response part must be "${kind}"`);
  if (part.headers.get('content-type') !== 'application/json; charset=utf-8') {
    throw new Error('response part content type');
  }
  const signature = parseDictionary(part.headers.get('expo-signature') ?? '');
  if (signature.get('keyid') !== keyid) throw new Error('response keyid mismatch');
  if (signature.get('alg') !== SIGNATURE_ALG) throw new Error('response alg mismatch');
  const sig = signature.get('sig');
  if (typeof sig !== 'string' || !verifyPart(part.body, sig, certificate)) {
    throw new Error('response signature does not verify with the registered certificate');
  }
  const json = JSON.parse(part.body.toString('utf8'));
  if (typeof json !== 'object' || json === null) throw new Error('response part is not an object');
  return { json, partBody: part.body };
}
