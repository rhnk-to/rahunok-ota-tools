// @ts-check
// Sign — первый job стадии Release. Получает только `sign` на ключ своей среды и чтение
// journal. Не скачивает payload, не запускает npm ci, не исполняет артефакт.
// Строит ответ сам из проверенного дескриптора и реестра, подписывает, проверяет.
//
//   node publisher/sign.mjs --environment staging --registry registry/registry.json \
//     --descriptor <descriptor.json> --out <dir>
// В ADO: внутри AzureCLI@2 (WIF sign connection); BUILD_BUILDID, SYSTEM_STAGEATTEMPT,
// SYSTEM_ACCESSTOKEN — из окружения job.

import { randomUUID } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { parseArgs } from 'node:util';

import { assertActiveRequests } from '../lib/ado-request.mjs';
import { BlobClient } from '../lib/blob.mjs';
import { ENVIRONMENTS } from '../lib/contract.mjs';
import { assertLaterThanJournal } from '../lib/journal.mjs';
import { keyFor, loadRegistry } from '../lib/registry.mjs';
import { verifyRepublish } from '../lib/republish.mjs';
import { latestRequestSerial } from '../lib/request-ledger.mjs';
import {
  buildSignedResponse,
  manifestFromDescriptor,
  rollbackDirective,
  verifySignedResponse,
} from '../lib/response.mjs';
import { SIGNED_SCHEMA } from '../lib/signed.mjs';
import { keyVaultSigner, localSigner, sha256Hex } from '../lib/signing.mjs';
import { STORAGE_RESOURCE, VAULT_RESOURCE, azCliToken } from '../lib/tokens.mjs';
import { Refusal, environmentArg, runCli } from './cli.mjs';
import { checkExpoClient, readDescriptor, verifyJobInputs } from './common.mjs';

/**
 * @param {{
 *   environment: import('../lib/contract.mjs').EnvironmentName,
 *   registry: import('../lib/registry.mjs').Registry,
 *   descriptorPath: string,
 *   outDir: string,
 *   blob: Pick<BlobClient, 'list'>,
 *   makeSigner: (key: import('../lib/registry.mjs').LoadedKey) => import('../lib/signing.mjs').Signer,
 *   env?: NodeJS.ProcessEnv,
 *   fetchImpl?: typeof fetch,
 *   now?: () => Date,
 *   log?: (line: string) => void,
 * }} input
 */
export async function sign({
  environment,
  registry,
  descriptorPath,
  outDir,
  blob,
  makeSigner,
  env = process.env,
  fetchImpl = fetch,
  now = () => new Date(),
  log = console.log,
}) {
  const config = registry.environments[environment];
  const { descriptor, sha256: descriptorSha256 } = await readDescriptor(descriptorPath);
  const { request, reader, buildId, prepareJobId, releaseStageAttempt } = await verifyJobInputs({
    environment,
    descriptor,
    descriptorSha256,
    ado: config.ado,
    env,
    fetchImpl,
  });

  const triple = {
    channel: descriptor.channel,
    runtimeVersion: descriptor.runtimeVersion,
    platform: descriptor.platform,
  };
  const { key, warnings } = keyFor(registry, environment, triple, now().getTime());
  if (request.keyid !== key.keyid) throw new Refusal('committed keyid does not match the registry');
  for (const warning of warnings) log(`##vso[task.logissue type=warning]${warning}`);
  if (descriptor.certificateSha256 !== key.certificateSha256) {
    throw new Refusal(
      'the export was fingerprinted with a certificate other than the registered one',
    );
  }
  if (descriptor.operation !== 'rollback-embedded') {
    const errors = checkExpoClient(descriptor, {
      origin: config.origin,
      appEnv: ENVIRONMENTS[environment].appEnv,
      keyid: key.keyid,
    });
    if (errors.length) throw new Refusal('public config of the export is not trusted', errors);
  }

  const latest = await latestRequestSerial(blob, triple);
  if (request.serial <= latest) {
    log(
      `Skipping ${triple.platform}: request serial ${request.serial} already consumed or superseded (${latest})`,
    );
    return null;
  }
  await verifyRepublish(reader, descriptor);

  const time = now().toISOString();
  await assertLaterThanJournal(blob, triple, time);

  const id = randomUUID();
  const kind = descriptor.operation === 'rollback-embedded' ? 'directive' : 'manifest';
  const json =
    kind === 'manifest'
      ? manifestFromDescriptor(descriptor, { id, createdAt: time, origin: config.origin })
      : rollbackDirective(time);
  await assertActiveRequests(reader, environment, { [descriptor.platform]: request });
  const signed = await buildSignedResponse({
    kind,
    json,
    signer: makeSigner(key),
    keyid: key.keyid,
  });
  verifySignedResponse({ ...signed, kind, keyid: key.keyid, certificate: key.x509 });

  const metadata = {
    schema: SIGNED_SCHEMA,
    environment,
    ...triple,
    kind,
    id,
    time,
    keyid: key.keyid,
    vaultKeyId: key.vaultKeyId,
    contentType: signed.contentType,
    responseSha256: sha256Hex(signed.body),
    partSha256: sha256Hex(signed.partBody),
    operationId: randomUUID(),
    descriptorSha256,
    requestSerial: request.serial,
    buildId,
    prepareJobId,
    releaseStageAttempt,
  };
  await mkdir(outDir, { recursive: true });
  await writeFile(join(outDir, 'response.multipart'), signed.body, { flag: 'wx' });
  await writeFile(join(outDir, 'signed.json'), `${JSON.stringify(metadata, null, 2)}\n`, {
    flag: 'wx',
  });
  log(
    `signed ${kind} ${id} for ${triple.channel}/${triple.runtimeVersion}/${triple.platform} ` +
      `(keyid ${key.keyid}, time ${time}, response sha256 ${metadata.responseSha256})`,
  );
  return metadata;
}

async function main() {
  const { values } = parseArgs({
    options: {
      environment: { type: 'string' },
      registry: { type: 'string' },
      descriptor: { type: 'string' },
      out: { type: 'string' },
    },
    strict: true,
  });
  const environment = environmentArg(values.environment);
  if (!values.registry || !values.descriptor || !values.out) {
    throw new Refusal('--registry, --descriptor and --out are required');
  }
  const registry = await loadRegistry(values.registry);
  const blob = new BlobClient({
    accountUrl: registry.environments[environment].storageAccountUrl,
    getToken: azCliToken(STORAGE_RESOURCE),
  });
  const vaultToken = azCliToken(VAULT_RESOURCE);
  // Локальный PEM — только изолированный стенд, явно и не в рабочем контуре.
  const standKey = process.env.OTA_STAND_PRIVATE_KEY_FILE;
  /** @type {(key: import('../lib/registry.mjs').LoadedKey) => import('../lib/signing.mjs').Signer} */
  let makeSigner = (key) => keyVaultSigner({ keyId: key.vaultKeyId, getToken: vaultToken });
  if (standKey) {
    if (process.env.OTA_STAND !== '1')
      throw new Refusal('OTA_STAND_PRIVATE_KEY_FILE requires OTA_STAND=1');
    const { readFile } = await import('node:fs/promises');
    const pem = await readFile(standKey, 'utf8');
    makeSigner = () => localSigner(pem);
  }
  await sign({
    environment,
    registry,
    descriptorPath: values.descriptor,
    outDir: values.out,
    blob,
    makeSigner,
  });
}

runCli(import.meta.url, main);
