// @ts-check
// Общее для Sign и Publish: загрузка дескриптора и сверка с запросом из GitHub.

import { readFile } from 'node:fs/promises';

import { adoReader, fetchJobArtifact, verifyCaller } from '../lib/ado-evidence.mjs';
import { readAppRequests } from '../lib/ado-request.mjs';
import { parseDescriptor } from '../lib/descriptor.mjs';
import {
  PREPARE_STAGE,
  RELEASE_STAGE,
  readRunContext,
  verifyRun,
  verifySuccessfulJob,
} from '../lib/provenance.mjs';
import { sha256Hex } from '../lib/signing.mjs';

import { checkCiSource } from './select-request.mjs';

import { Refusal, requiredEnv } from './cli.mjs';

/**
 * Дескриптор: байты файла → digest, затем строгий разбор.
 * @param {string} path
 */
export async function readDescriptor(path) {
  const bytes = await readFile(path);
  const sha256 = sha256Hex(bytes);
  return { bytes, sha256, descriptor: parseDescriptor(JSON.parse(bytes.toString('utf8'))) };
}

/**
 * @param {{
 *   environment: import('../lib/contract.mjs').EnvironmentName,
 *   descriptor: import('../lib/descriptor.mjs').Descriptor,
 *   descriptorSha256: string,
 *   ado: import('../lib/provenance.mjs').AdoPolicy,
 *   env: NodeJS.ProcessEnv,
 *   fetchImpl: typeof fetch,
 * }} input
 */
export async function verifyJobInputs({
  environment,
  descriptor,
  descriptorSha256,
  ado,
  env,
  fetchImpl,
}) {
  if (checkCiSource(env) !== environment || descriptor.environment !== environment)
    throw new Refusal('descriptor or build environment does not match the release environment');
  const platform = requiredEnv('OTA_PLATFORM', env);
  const buildId = requiredEnv('BUILD_BUILDID', env);
  const prepareJobId = requiredEnv('OTA_PREPARE_JOB_ID', env);
  const releaseStageAttempt = Number(requiredEnv('SYSTEM_STAGEATTEMPT', env));
  if (descriptorSha256 !== requiredEnv('OTA_PREPARE_DIGEST', env))
    throw new Refusal('descriptorSha256 does not match the Prepare output');
  if (
    descriptor.source.buildId !== buildId ||
    descriptor.source.prepareJobId !== prepareJobId ||
    descriptor.platform !== platform
  )
    throw new Refusal('descriptor does not match this run, Prepare job and platform');

  const reader = adoReader(ado, requiredEnv('SYSTEM_ACCESSTOKEN', env), fetchImpl);
  const { run, timeline } = await readRunContext(reader, buildId);
  const { appSha, toolsSha, appRef } = verifyRun(ado, run, environment, buildId);
  if (
    appSha !== requiredEnv('BUILD_SOURCEVERSION', env) ||
    appSha !== descriptor.source.sha ||
    appRef !== descriptor.source.ref ||
    ado.appRepository.toLowerCase() !== descriptor.source.repository.toLowerCase()
  )
    throw new Refusal('descriptor source does not match the app commit of this run');
  verifySuccessfulJob(timeline, prepareJobId, PREPARE_STAGE, [`prepare.prepare_${platform}`]);
  if (
    !Number.isSafeInteger(releaseStageAttempt) ||
    releaseStageAttempt < 1 ||
    !timeline.some(
      (r) =>
        r.type === 'Stage' &&
        r.identifier?.toLowerCase() === RELEASE_STAGE &&
        r.attempt === releaseStageAttempt,
    )
  )
    throw new Refusal('different Release attempt in the ADO timeline');

  await verifyCaller(reader, run, appSha, environment);
  const request = (await readAppRequests(reader, environment, appSha))[descriptor.platform];
  if (
    !request ||
    request.operation !== descriptor.operation ||
    request.expectRuntime !== descriptor.runtimeVersion
  )
    throw new Refusal('descriptor does not match the committed release request');
  if (
    request.operation === 'republish' &&
    (request.source.buildId !== descriptor.republishOf?.buildId ||
      request.source.prepareJobId !== descriptor.republishOf.prepareJobId ||
      request.source.publishJobId !== descriptor.republishOf.publishJobId)
  ) {
    throw new Refusal('republish source does not match the committed release request');
  }
  const artifact = await fetchJobArtifact(reader, buildId, prepareJobId, 'descriptor');
  if (sha256Hex(artifact) !== descriptorSha256)
    throw new Refusal('ADO descriptor artifact digest does not match the Prepare output');
  return { request, reader, appSha, toolsSha, appRef, buildId, prepareJobId, releaseStageAttempt };
}

/**
 * Публичная конфигурация в подписанном манифесте должна быть того же флейвора и origin.
 * @param {import('../lib/descriptor.mjs').Descriptor} descriptor
 * @param {{ origin: string, appEnv: string, keyid: string }} expected
 * @returns {string[]}
 */
export function checkExpoClient(descriptor, expected) {
  /** @type {string[]} */
  const errors = [];
  const client = /** @type {Record<string, any>} */ (descriptor.expoClient ?? {});
  const extra = client.extra ?? {};
  const updates = client.updates ?? {};
  if (extra.appEnv !== expected.appEnv)
    errors.push(`expoClient.extra.appEnv must be ${expected.appEnv}`);
  if (extra.qrpayDevEmail !== '' || extra.qrpayDevSecret !== '') {
    errors.push('expoClient carries dev sign-in values');
  }
  if (updates.url !== `${expected.origin}/manifest`) errors.push('expoClient.updates.url');
  if (updates.requestHeaders?.['expo-channel-name'] !== descriptor.channel) {
    errors.push('expoClient.updates.requestHeaders channel');
  }
  // `expo config --type public` убирает поля подписи; если они есть — только ключ тройки.
  const metadata = updates.codeSigningMetadata;
  if (
    metadata !== undefined &&
    (metadata?.keyid !== expected.keyid || metadata?.alg !== 'rsa-v1_5-sha256')
  ) {
    errors.push('expoClient.updates.codeSigningMetadata does not match the registered key');
  }
  return errors;
}
