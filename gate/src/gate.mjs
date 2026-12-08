// @ts-check
// Внешний gate (Invoke Azure Function check, асинхронный режим) на sign/write connections
// среды. До выдачи credential сверяет подтверждение текущей попытки Release с прогоном:
// repo/ref/version self и tools, разрешённый владельцем tools SHA, успешный Prepare из
// timeline. Решение — TaskCompleted в ADO. Без доступа к OTA-записи и Key Vault.

import {
  adoReader,
  fetchJobArtifact,
  verifyCaller,
  verifyManualApprovals,
} from '../../lib/ado-evidence.mjs';
import { compareApprovalWithDescriptor, parseApproval } from '../../lib/approval.mjs';
import { CONTAINERS, approvalBlobName } from '../../lib/contract.mjs';
import { parseDescriptor } from '../../lib/descriptor.mjs';
import { RELEASE_STAGE, fetchRunContext, verifyRunProvenance } from '../../lib/provenance.mjs';
import { verifyRepublish } from '../../lib/republish.mjs';
import { sha256Hex } from '../../lib/signing.mjs';

/**
 * @typedef {{
 *   planUrl: string,
 *   projectId: string,
 *   hubName: string,
 *   planId: string,
 *   jobId: string,
 *   taskInstanceId: string,
 *   buildId: string,
 *   authToken: string,
 * }} CheckRequest
 * @typedef {{
 *   environment: import('../../lib/contract.mjs').EnvironmentName,
 *   projectId: string,
 *   ado: import('../../lib/provenance.mjs').AdoPolicy,
 *   allowedToolsShas: string[],
 * }} GatePolicy
 */

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Разбор заголовков вызова check. Токен принимается только для своей организации и
 * проекта: gate не отправит его на чужой URL.
 * @param {{ get(name: string): string | null }} headers
 * @param {GatePolicy} policy
 * @returns {CheckRequest}
 */
export function parseCheckHeaders(headers, policy) {
  /** @param {string} name */
  const get = (name) => {
    const value = headers.get(name);
    if (!value) throw new Error(`missing header ${name}`);
    return value;
  };
  return validateCheck(
    {
      planUrl: get('PlanUrl'),
      projectId: get('ProjectId'),
      hubName: get('HubName'),
      planId: get('PlanId'),
      jobId: get('JobId'),
      taskInstanceId: get('TaskInstanceId'),
      buildId: get('BuildId'),
      authToken: get('AuthToken'),
    },
    policy,
  );
}

/**
 * Те же проверки для сообщения из очереди.
 * @param {unknown} value
 * @param {GatePolicy} policy
 * @returns {CheckRequest}
 */
export function validateCheck(value, policy) {
  if (typeof value !== 'object' || value === null) throw new Error('check is not an object');
  const request = /** @type {CheckRequest} */ (value);
  for (const key of /** @type {(keyof CheckRequest)[]} */ ([
    'planUrl',
    'projectId',
    'hubName',
    'planId',
    'jobId',
    'taskInstanceId',
    'buildId',
    'authToken',
  ])) {
    if (typeof request[key] !== 'string' || !request[key]) throw new Error(`check field ${key}`);
  }
  if (request.planUrl !== policy.ado.organizationUrl) throw new Error('foreign organization');
  if (request.projectId.toLowerCase() !== policy.projectId.toLowerCase()) {
    throw new Error('foreign project');
  }
  if (request.hubName !== 'build') throw new Error('unexpected hub');
  for (const id of [request.planId, request.jobId, request.taskInstanceId]) {
    if (!GUID_RE.test(id)) throw new Error('malformed plan identifiers');
  }
  if (!/^\d{1,12}$/.test(request.buildId)) throw new Error('malformed BuildId');
  return request;
}

/**
 * @param {{
 *   request: CheckRequest,
 *   policy: GatePolicy,
 *   blob: Pick<import('../../lib/blob.mjs').BlobClient, 'getBuffer'>,
 *   fetchImpl?: typeof fetch,
 * }} input
 * @returns {Promise<string[]>} причины отказа; пусто — разрешить
 */
export async function evaluateCheck({ request, policy, blob, fetchImpl = fetch }) {
  if (!policy.ado.pipelineId || !policy.allowedToolsShas.length)
    return ['gate policy is not enabled'];
  const { run, timeline } = await fetchRunContext({
    policy: policy.ado,
    buildId: request.buildId,
    token: request.authToken,
    fetchImpl,
  });
  const release = timeline.find(
    (r) => r.type === 'Stage' && (r.identifier ?? r.name ?? '').toLowerCase() === RELEASE_STAGE,
  );
  if (!release?.attempt) return ['release stage attempt is unknown'];
  const name = approvalBlobName(policy.environment, request.buildId, release.attempt);
  const found = await blob.getBuffer(CONTAINERS.approvals, name);
  if (!found) return [`no owner approval for this Release attempt (${name})`];
  let approval;
  try {
    approval = parseApproval(JSON.parse(found.body.toString('utf8')));
  } catch (error) {
    return [`approval record is invalid: ${error instanceof Error ? error.message : error}`];
  }
  if (approval.environment !== policy.environment) return ['approval is for another environment'];
  const reasons = verifyRunProvenance({
    policy: policy.ado,
    approval,
    run,
    timeline,
    allowedToolsShas: policy.allowedToolsShas,
  });
  if (reasons.length) return reasons;
  const ado = adoReader(policy.ado, request.authToken, fetchImpl);
  await verifyCaller(ado, run, approval.appSha);
  await verifyManualApprovals(ado, approval, timeline, request.planId);
  const bytes = await fetchJobArtifact(ado, approval.buildId, approval.prepareJobId, 'descriptor');
  const digest = sha256Hex(bytes);
  if (digest !== approval.descriptorSha256)
    return ['ADO descriptor artifact digest differs from the approval'];
  const descriptor = parseDescriptor(JSON.parse(bytes.toString('utf8')));
  const errors = compareApprovalWithDescriptor(approval, descriptor, digest);
  if (!errors.length) await verifyRepublish(ado, run, descriptor, blob);
  return errors;
}

/**
 * Решение в ADO (Post Event TaskCompleted).
 * @param {CheckRequest} request
 * @param {'succeeded' | 'failed'} result
 * @param {typeof fetch} [fetchImpl]
 */
export async function postDecision(request, result, fetchImpl = fetch) {
  const url =
    `${request.planUrl}${request.projectId}/_apis/distributedtask/hubs/${request.hubName}` +
    `/plans/${request.planId}/events?api-version=2.0-preview.1`;
  const response = await fetchImpl(url, {
    method: 'POST',
    headers: { authorization: `Bearer ${request.authToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      name: 'TaskCompleted',
      taskId: request.taskInstanceId,
      jobId: request.jobId,
      result,
    }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) throw new Error(`post decision: HTTP ${response.status}`);
}
