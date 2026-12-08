// @ts-check
// Общее для Sign, Publish и approve: окружение ADO, загрузка и сверка входов.

import { readFile } from 'node:fs/promises';

import {
  adoReader,
  fetchJobArtifact,
  verifyCaller,
  verifyManualApprovals,
} from '../lib/ado-evidence.mjs';
import { parseApproval, compareApprovalWithDescriptor } from '../lib/approval.mjs';
import { CONTAINERS, approvalBlobName } from '../lib/contract.mjs';
import { parseDescriptor } from '../lib/descriptor.mjs';
import { fetchRunContext, verifyRunProvenance } from '../lib/provenance.mjs';
import { verifyRepublish } from '../lib/republish.mjs';
import { sha256Hex } from '../lib/signing.mjs';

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
 * Подтверждение текущей попытки Release из контейнера approvals.
 * @param {Pick<import('../lib/blob.mjs').BlobClient, 'getBuffer'>} blob
 * @param {import('../lib/contract.mjs').EnvironmentName} environment
 * @param {string} buildId
 * @param {number} releaseStageAttempt
 */
export async function readApproval(blob, environment, buildId, releaseStageAttempt) {
  const name = approvalBlobName(environment, buildId, releaseStageAttempt);
  const found = await blob.getBuffer(CONTAINERS.approvals, name);
  if (!found) {
    throw new Refusal(
      `no owner approval ${CONTAINERS.approvals}/${name}: the current Release attempt is not approved`,
    );
  }
  return {
    approval: parseApproval(JSON.parse(found.body.toString('utf8'))),
    sha256: sha256Hex(found.body),
  };
}

/**
 * Полная сверка входов job: дескриптор ↔ подтверждение ↔ прогон ADO.
 * @param {{
 *   environment: import('../lib/contract.mjs').EnvironmentName,
 *   descriptor: import('../lib/descriptor.mjs').Descriptor,
 *   descriptorSha256: string,
 *   approval: import('../lib/approval.mjs').Approval,
 *   ado: import('../lib/provenance.mjs').AdoPolicy,
 *   blob: Pick<import('../lib/blob.mjs').BlobClient, 'getBuffer'>,
 *   env?: NodeJS.ProcessEnv,
 *   fetchImpl?: typeof fetch,
 * }} input
 */
export async function verifyJobInputs({
  environment,
  descriptor,
  descriptorSha256,
  approval,
  ado,
  blob,
  env = process.env,
  fetchImpl = fetch,
}) {
  /** @type {string[]} */
  const errors = [];
  if (descriptor.environment !== environment) errors.push('descriptor environment');
  if (approval.environment !== environment) errors.push('approval environment');
  errors.push(...compareApprovalWithDescriptor(approval, descriptor, descriptorSha256));
  const buildId = requiredEnv('BUILD_BUILDID', env);
  if (buildId !== approval.buildId) errors.push('approval is for another run');
  if (Number(requiredEnv('SYSTEM_STAGEATTEMPT', env)) !== approval.releaseStageAttempt) {
    errors.push('approval is for another Release attempt');
  }
  if (errors.length) throw new Refusal('inputs do not match the approval', errors);

  const token = requiredEnv('SYSTEM_ACCESSTOKEN', env);
  const { run, timeline } = await fetchRunContext({
    policy: ado,
    buildId,
    token,
    fetchImpl,
  });
  const provenance = verifyRunProvenance({
    policy: ado,
    approval,
    run,
    timeline,
    allowedToolsShas: null,
  });
  if (provenance.length)
    throw new Refusal('run provenance does not match the approval', provenance);
  const reader = adoReader(ado, token, fetchImpl);
  await verifyCaller(reader, run, approval.appSha);
  await verifyManualApprovals(reader, approval, timeline, requiredEnv('SYSTEM_PLANID', env));
  const artifact = await fetchJobArtifact(reader, buildId, approval.prepareJobId, 'descriptor');
  if (sha256Hex(artifact) !== descriptorSha256)
    throw new Refusal('ADO descriptor artifact digest does not match the approval');
  await verifyRepublish(reader, run, descriptor, blob);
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
