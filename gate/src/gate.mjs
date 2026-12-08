// @ts-check
// External WIF admission; independent of the release YAML and the selected tools commit.
import { adoReader, verifyCaller } from '../../lib/ado-evidence.mjs';
import { assertActiveRequests, readAppRequests } from '../../lib/ado-request.mjs';
import { verifyRun } from '../../lib/provenance.mjs';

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
 * Хаб плана, из которого пришёл вызов. Invoke Azure Function как check ресурса
 * (Approvals & Checks) исполняется в плане хаба `checks`, а не в orchestration plan сборки;
 * `build` — агентless-задача внутри самой сборки.
 */
export const CHECK_HUBS = /** @type {const} */ (['build', 'checks']);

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
  if (!(/** @type {readonly string[]} */ (CHECK_HUBS).includes(request.hubName))) {
    throw new Error('unexpected hub');
  }
  for (const id of [request.planId, request.jobId, request.taskInstanceId]) {
    if (!GUID_RE.test(id)) throw new Error('malformed plan identifiers');
  }
  if (!/^\d{1,12}$/.test(request.buildId)) throw new Error('malformed BuildId');
  return request;
}

/**
 * @param {{ request: CheckRequest, policy: GatePolicy, fetchImpl?: typeof fetch }} input
 */
export async function evaluateCheck({ request, policy, fetchImpl = fetch }) {
  if (
    !Number.isSafeInteger(policy.ado.pipelineId) ||
    policy.ado.pipelineId < 1 ||
    !policy.allowedToolsShas.length
  )
    throw new Error('gate policy is not enabled');
  const ado = adoReader(policy.ado, request.authToken, fetchImpl);
  const { buildId } = request;
  const build =
    /** @type {{ id?: number, definition?: { id?: number }, orchestrationPlan?: { planId?: string }, reason?: string, sourceBranch?: string, sourceVersion?: string }} */ (
      await ado.get(`build/builds/${buildId}?api-version=7.1`).then((r) => r.json())
    );
  if (String(build.id) !== buildId || build.definition?.id !== policy.ado.pipelineId) {
    throw new Error('ADO build does not belong to the allowed pipeline and callback plan');
  }
  await assertCallbackBelongsToBuild(ado, request, build);
  if (build.reason !== 'individualCI' && build.reason !== 'batchedCI') {
    throw new Error('WIF requires a CI-triggered build');
  }
  const run = /** @type {import('../../lib/provenance.mjs').AdoRun} */ (
    await ado
      .get(`pipelines/${policy.ado.pipelineId}/runs/${buildId}?api-version=7.1`)
      .then((r) => r.json())
  );
  const { appRef, appSha, toolsSha } = verifyRun(policy.ado, run, policy.environment, buildId);
  if (build.sourceBranch !== appRef || build.sourceVersion !== appSha)
    throw new Error('ADO build source does not match the environment branch and app commit');
  if (!policy.allowedToolsShas.includes(toolsSha))
    throw new Error('tools SHA is not in the owner allowlist');
  await verifyCaller(ado, run, appSha, policy.environment);
  const selected = await readAppRequests(ado, policy.environment, appSha);
  if (!Object.keys(selected).length) throw new Error('no OTA platform selected in the run commit');
  // ADO checks service connections for the entire Release stage, not one platform job.
  await assertActiveRequests(ado, policy.environment, selected);
}

/**
 * Вызов должен принадлежать этой сборке. Хаб `build`: план вызова — orchestration plan
 * сборки. Хаб `checks`: у проверки свой план, поэтому в timeline сборки должна быть
 * незавершённая запись Checkpoint с id из вызова (план, job или экземпляр задачи).
 * @param {{ get(path: string): Promise<Response> }} ado
 * @param {CheckRequest} request
 * @param {{ orchestrationPlan?: { planId?: string } }} build
 */
async function assertCallbackBelongsToBuild(ado, request, build) {
  if (request.hubName === 'build') {
    if (build.orchestrationPlan?.planId !== request.planId) {
      throw new Error('ADO build does not belong to the allowed pipeline and callback plan');
    }
    return;
  }
  const timeline = /** @type {{ records?: { id?: string, type?: string, state?: string }[] }} */ (
    await ado
      .get(`build/builds/${request.buildId}/timeline?api-version=7.1`)
      .then((r) => r.json())
  );
  const ids = new Set(
    [request.planId, request.jobId, request.taskInstanceId].map((id) => id.toLowerCase()),
  );
  const pending = (timeline.records ?? []).some(
    (record) =>
      typeof record.id === 'string' &&
      ids.has(record.id.toLowerCase()) &&
      typeof record.type === 'string' &&
      record.type.startsWith('Checkpoint') &&
      record.state !== 'completed',
  );
  if (!pending) throw new Error('check callback plan is not a pending checkpoint of this build');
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
    redirect: 'error',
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
