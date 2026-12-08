// @ts-check
// Publish — второй job Release (dependsOn: Sign). Единственный с правом записи OTA blobs
// своей среды; без `sign` и PEM. Сверяет всё заново, загружает ассеты и готовый ответ,
// последней записью переключает указатель тройки (CAS) и проверяет origin.
//
//   node publisher/publish.mjs --environment staging --registry registry/registry.json \
//     --descriptor <descriptor.json> --signed <sign-artifact-dir> [--payload <payload-dir>] \
//     --journal-out <file>

import { readFile, writeFile } from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import { parseArgs } from 'node:util';

import { RequestRevokedError, assertActiveRequests } from '../lib/ado-request.mjs';
import { BlobClient, BlobConditionError } from '../lib/blob.mjs';
import {
  CONTAINERS,
  PROTOCOL_VERSION,
  SIGNATURE_ALG,
  assetBlobName,
  pointerPath,
  responsePath,
} from '../lib/contract.mjs';
import { assertLaterThanJournal, writeJournal } from '../lib/journal.mjs';
import { POINTER_SCHEMA, parsePointer } from '../lib/pointer.mjs';
import { keyFor, loadRegistry } from '../lib/registry.mjs';
import { verifyRepublish } from '../lib/republish.mjs';
import { consumeRequest } from '../lib/request-ledger.mjs';
import {
  manifestFromDescriptor,
  rollbackDirective,
  verifySignedResponse,
} from '../lib/response.mjs';
import { parseSigned } from '../lib/signed.mjs';
import { md5Hex, sha256Base64Url, sha256Hex } from '../lib/signing.mjs';
import { STORAGE_RESOURCE, azCliToken } from '../lib/tokens.mjs';
import { Refusal, environmentArg, requiredEnv, runCli } from './cli.mjs';
import { readDescriptor, verifyJobInputs } from './common.mjs';

/**
 * @typedef {Pick<BlobClient, 'getBuffer' | 'put' | 'list'>} BlobRW
 */

/**
 * @param {{
 *   environment: import('../lib/contract.mjs').EnvironmentName,
 *   registry: import('../lib/registry.mjs').Registry,
 *   descriptorPath: string,
 *   signedDir: string,
 *   payloadDir: string | null,
 *   journalOut: string | null,
 *   blob: BlobRW,
 *   env?: NodeJS.ProcessEnv,
 *   fetchImpl?: typeof fetch,
 *   originFetch?: typeof fetch,
 *   now?: () => Date,
 *   log?: (line: string) => void,
 * }} input
 */
export async function publish({
  environment,
  registry,
  descriptorPath,
  signedDir,
  payloadDir,
  journalOut,
  blob,
  env = process.env,
  fetchImpl = fetch,
  originFetch = fetch,
  now = () => new Date(),
  log = console.log,
}) {
  const config = registry.environments[environment];
  const { descriptor, sha256: descriptorSha256 } = await readDescriptor(descriptorPath);
  const { request, reader, buildId, prepareJobId, releaseStageAttempt, appSha, appRef, toolsSha } =
    await verifyJobInputs({
      environment,
      descriptor,
      descriptorSha256,
      ado: config.ado,
      env,
      fetchImpl,
    });

  // ── артефакт Sign ──────────────────────────────────────────────────────────
  const signed = parseSigned(JSON.parse(await readFile(join(signedDir, 'signed.json'), 'utf8')));
  const response = await readFile(join(signedDir, 'response.multipart'));
  const triple = {
    channel: descriptor.channel,
    runtimeVersion: descriptor.runtimeVersion,
    platform: descriptor.platform,
  };
  const { key } = keyFor(registry, environment, triple, now().getTime());
  if (request.keyid !== key.keyid || descriptor.certificateSha256 !== key.certificateSha256)
    throw new Refusal('committed key or descriptor certificate does not match the registry');
  await verifyRepublish(reader, descriptor);
  const kind = descriptor.operation === 'rollback-embedded' ? 'directive' : 'manifest';
  /** @type {string[]} */
  const mismatch = [];
  /** @param {string} name @param {unknown} a @param {unknown} b */
  const same = (name, a, b) => {
    if (a !== b) mismatch.push(name);
  };
  same('environment', signed.environment, environment);
  same('channel', signed.channel, triple.channel);
  same('runtimeVersion', signed.runtimeVersion, triple.runtimeVersion);
  same('platform', signed.platform, triple.platform);
  same('kind', signed.kind, kind);
  same('keyid', signed.keyid, key.keyid);
  same('vaultKeyId', signed.vaultKeyId, key.vaultKeyId);
  same('descriptorSha256', signed.descriptorSha256, descriptorSha256);
  same('requestSerial', signed.requestSerial, request.serial);
  same('buildId', signed.buildId, buildId);
  same('prepareJobId', signed.prepareJobId, prepareJobId);
  same('releaseStageAttempt', signed.releaseStageAttempt, releaseStageAttempt);
  same('responseSha256', signed.responseSha256, sha256Hex(response));
  if (mismatch.length)
    throw new Refusal('Sign artifact does not match the release inputs', mismatch);

  const { partBody } = verifySignedResponse({
    body: response,
    contentType: signed.contentType,
    kind,
    keyid: key.keyid,
    certificate: key.x509,
  });
  if (sha256Hex(partBody) !== signed.partSha256) throw new Refusal('signed part hash mismatch');
  // Подписанные байты должны быть ровно тем, что следует из дескриптора и реестра.
  const expected =
    kind === 'manifest'
      ? manifestFromDescriptor(descriptor, {
          id: signed.id,
          createdAt: signed.time,
          origin: config.origin,
        })
      : rollbackDirective(signed.time);
  if (!partBody.equals(Buffer.from(JSON.stringify(expected), 'utf8'))) {
    throw new Refusal('signed JSON differs from the one derived from the verified descriptor');
  }

  await assertActiveRequests(reader, environment, { [descriptor.platform]: request });

  // ── payload: пересчёт хэшей до любой записи ────────────────────────────────
  /** @type {{ hash: string, contentType: string, bytes: Buffer }[]} */
  const uploads = [];
  if (kind === 'manifest') {
    if (!payloadDir) throw new Refusal('--payload is required for publish and republish');
    const root = resolve(payloadDir);
    const files = [
      /** @type {import('../lib/descriptor.mjs').FileEntry} */ (descriptor.launchAsset),
      ...descriptor.assets,
    ];
    /** @type {Set<string>} */
    const seen = new Set();
    for (const entry of files) {
      const path = resolve(root, entry.path);
      if (!path.startsWith(root + sep)) throw new Refusal(`payload path escapes: ${entry.path}`);
      const bytes = await readFile(path);
      if (
        bytes.length !== entry.size ||
        sha256Base64Url(bytes) !== entry.sha256 ||
        md5Hex(bytes) !== entry.md5
      ) {
        throw new Refusal(`payload file differs from the descriptor: ${entry.path}`);
      }
      if (seen.has(entry.sha256)) continue;
      seen.add(entry.sha256);
      uploads.push({ hash: entry.sha256, contentType: entry.contentType, bytes });
    }
  } else if (payloadDir) {
    throw new Refusal('rollback carries no payload');
  }

  await assertLaterThanJournal(blob, triple, signed.time);

  // ── ассеты по хэшу: только создание; существующие — после сверки содержимого ──
  for (const upload of uploads) {
    const name = assetBlobName(upload.hash);
    try {
      await blob.put(CONTAINERS.assets, name, upload.bytes, {
        contentType: upload.contentType,
        ifNoneMatch: '*',
      });
    } catch (error) {
      if (!(error instanceof BlobConditionError)) throw error;
    }
    const stored = await blob.getBuffer(CONTAINERS.assets, name);
    if (!stored || sha256Base64Url(stored.body) !== upload.hash) {
      throw new Refusal(`asset on origin differs from its hash: ${upload.hash}`);
    }
    if (stored.contentType !== upload.contentType) {
      throw new Refusal(`asset ${upload.hash} exists with type ${stored.contentType}`);
    }
  }
  log(`assets verified on origin: ${uploads.length}`);

  // ── неизменяемый ответ ───────────────────────────────────────────────────────
  const responseName = responsePath(triple, signed.id);
  await blob.put(CONTAINERS.manifests, responseName, response, {
    contentType: signed.contentType,
    ifNoneMatch: '*',
  });
  const storedResponse = await blob.getBuffer(CONTAINERS.manifests, responseName);
  if (!storedResponse || sha256Hex(storedResponse.body) !== signed.responseSha256) {
    throw new Refusal('stored response differs from the signed one; pointer not switched');
  }

  // ── CAS указателя ────────────────────────────────────────────────────────────
  const currentName = pointerPath(triple);
  const previous = await blob.getBuffer(CONTAINERS.manifests, currentName);
  const previousPointer = previous
    ? parsePointer(JSON.parse(previous.body.toString('utf8')), triple)
    : null;
  if (previousPointer && !(signed.time > previousPointer.time)) {
    throw new Refusal('current release is newer than this response; pointer not switched');
  }
  const pointer = {
    schema: POINTER_SCHEMA,
    ...triple,
    kind,
    id: signed.id,
    time: signed.time,
    keyid: signed.keyid,
    responsePath: responseName,
    contentType: signed.contentType,
    responseSha256: signed.responseSha256,
    operationId: signed.operationId,
  };
  parsePointer(pointer, triple);
  const journalBase = {
    environment,
    ...triple,
    operation: descriptor.operation,
    kind,
    id: signed.id,
    time: signed.time,
    keyid: signed.keyid,
    vaultKeyId: signed.vaultKeyId,
    operationId: signed.operationId,
    responseSha256: signed.responseSha256,
    descriptorSha256,
    requestSerial: request.serial,
    buildId,
    prepareJobId,
    publishJobId: requiredEnv('SYSTEM_JOBID', env),
    releaseStageAttempt,
    appRef,
    appSha,
    toolsSha,
    previous: previousPointer
      ? {
          id: previousPointer.id,
          kind: previousPointer.kind,
          time: previousPointer.time,
          etag: previous?.etag,
        }
      : null,
    republishOf: descriptor.republishOf,
  };
  /** @param {Record<string, unknown>} record */
  const localJournal = async (record) => {
    if (journalOut) await writeFile(journalOut, `${JSON.stringify(record, null, 2)}\n`);
  };
  await localJournal({ ...journalBase, status: 'intent' });
  await writeJournal(blob, triple, signed.time, signed.id, 'intent', journalBase);
  await consumeRequest(blob, triple, request.serial, journalBase);

  const pointerBytes = Buffer.from(`${JSON.stringify(pointer, null, 2)}\n`);
  // Narrow the revocation window: read HEAD again after the ledger write, immediately before CAS.
  try {
    await assertActiveRequests(reader, environment, { [descriptor.platform]: request });
  } catch (error) {
    const outcome = {
      ...journalBase,
      status: error instanceof RequestRevokedError ? 'revoked' : 'indeterminate-check',
      finishedAt: now().toISOString(),
    };
    await localJournal(outcome);
    await writeJournal(blob, triple, signed.time, signed.id, 'outcome', outcome);
    throw error;
  }
  try {
    await blob.put(
      CONTAINERS.manifests,
      currentName,
      pointerBytes,
      previous
        ? { contentType: 'application/json', ifMatch: previous.etag }
        : { contentType: 'application/json', ifNoneMatch: '*' },
    );
  } catch (error) {
    const conflict = error instanceof BlobConditionError;
    let observedEtag = null;
    let observedOperationId = null;
    if (!conflict) {
      try {
        const after = await blob.getBuffer(CONTAINERS.manifests, currentName);
        observedEtag = after?.etag ?? null;
        observedOperationId = after
          ? parsePointer(JSON.parse(after.body.toString('utf8')), triple).operationId
          : null;
      } catch {
        // An unsuccessful read-back cannot establish what was served.
      }
    }
    if (conflict || observedOperationId !== signed.operationId) {
      const outcome = {
        ...journalBase,
        status: conflict ? 'conflict' : 'indeterminate',
        observedEtag,
        observedOperationId,
        finishedAt: now().toISOString(),
      };
      await localJournal(outcome);
      await writeJournal(blob, triple, signed.time, signed.id, 'outcome', outcome);
      throw new Refusal(
        conflict
          ? 'pointer changed since it was read (412/409): another release won; reconcile before retrying'
          : 'pointer write outcome is indeterminate; reconcile Blob versions by operationId before retrying',
      );
    }
    log('pointer write reported an error but the pointer carries this operation: switched');
  }
  log(`pointer switched: ${currentName} → ${kind} ${signed.id}`);

  // ── контрольный GET через публичный origin ───────────────────────────────────
  let status = 'published';
  /** @type {string | null} */
  let verifyError = null;
  try {
    const check = await originFetch(`${config.origin}/manifest`, {
      headers: {
        'expo-protocol-version': PROTOCOL_VERSION,
        accept: 'multipart/mixed',
        'expo-platform': triple.platform,
        'expo-runtime-version': triple.runtimeVersion,
        'expo-channel-name': triple.channel,
        'expo-expect-signature': `sig, keyid="${key.keyid}", alg="${SIGNATURE_ALG}"`,
        'cache-control': 'no-cache',
      },
      signal: AbortSignal.timeout(30_000),
    });
    if (check.status !== 200) throw new Error(`origin answered ${check.status}`);
    const body = Buffer.from(await check.arrayBuffer());
    const contentType = check.headers.get('content-type') ?? '';
    const { json } = verifySignedResponse({
      body,
      contentType,
      kind,
      keyid: key.keyid,
      certificate: key.x509,
    });
    const served =
      kind === 'manifest'
        ? json.id
        : /** @type {{ parameters?: { commitTime?: string } }} */ (json).parameters?.commitTime;
    if (served !== (kind === 'manifest' ? signed.id : signed.time)) {
      throw new Error('origin serves another response');
    }
  } catch (error) {
    status = 'published-unverified';
    verifyError = error instanceof Error ? error.message : String(error);
  }
  const outcome = { ...journalBase, status, verifyError, finishedAt: now().toISOString() };
  await localJournal(outcome);
  await writeJournal(blob, triple, signed.time, signed.id, 'outcome', outcome);
  if (verifyError) {
    throw new Refusal(
      `pointer WAS switched, but the origin check failed: ${verifyError}. Do not republish blindly; inspect the origin`,
    );
  }
  log(`origin serves ${kind} ${signed.id}`);
  return outcome;
}

async function main() {
  const { values } = parseArgs({
    options: {
      environment: { type: 'string' },
      registry: { type: 'string' },
      descriptor: { type: 'string' },
      signed: { type: 'string' },
      payload: { type: 'string' },
      'journal-out': { type: 'string' },
    },
    strict: true,
  });
  const environment = environmentArg(values.environment);
  if (!values.registry || !values.descriptor || !values.signed) {
    throw new Refusal('--registry, --descriptor and --signed are required');
  }
  const registry = await loadRegistry(values.registry);
  const blob = new BlobClient({
    accountUrl: registry.environments[environment].storageAccountUrl,
    getToken: azCliToken(STORAGE_RESOURCE),
  });
  await publish({
    environment,
    registry,
    descriptorPath: values.descriptor,
    signedDir: values.signed,
    payloadDir: values.payload ?? null,
    journalOut: values['journal-out'] ?? null,
    blob,
  });
}

runCli(import.meta.url, main);
