// @ts-check
// Сверка подтверждения с фактическим прогоном ADO: метаданные Run (repo/ref/version self и
// tools, параметры) и timeline (успешный Prepare, попытка Release).
// Источник — REST ADO, а не JSON экспортера. Используют gate, Sign и Publish.

import { ENVIRONMENTS } from './contract.mjs';
import { adoReader } from './ado-evidence.mjs';

/**
 * @typedef {{
 *   organizationUrl: string,
 *   project: string,
 *   pipelineId: number,
 *   appRepository: string,
 *   toolsRepository: string,
 *   githubConnectionId: string,
 *   callerSha256: string,
 *   approverIds: string[],
 *   approvalChecks: { resourceId: string, checkId: number }[],
 * }} AdoPolicy
 * @typedef {{
 *   id: number,
 *   pipeline?: { id?: number, revision?: number },
 *   resources?: { repositories?: Record<string, { repository?: { fullName?: string }, refName?: string, version?: string }> },
 *   templateParameters?: Record<string, unknown>,
 * }} AdoRun
 * @typedef {{
 *   id: string,
 *   parentId: string | null,
 *   type: string,
 *   name?: string,
 *   identifier?: string | null,
 *   state?: string,
 *   result?: string | null,
 *   attempt?: number,
 *   previousAttempts?: { attempt: number, recordId: string, timelineId: string }[],
 * }} TimelineRecord
 */

export const PREPARE_STAGE = 'prepare';
export const RELEASE_STAGE = 'release';

/**
 * @param {TimelineRecord[]} records
 * @param {TimelineRecord} record
 */
function stageOf(records, record) {
  const byId = new Map(records.map((r) => [r.id, r]));
  /** @type {TimelineRecord | undefined} */
  let current = record;
  for (let depth = 0; current && depth < 5; depth += 1) {
    if (current.type === 'Stage') return current;
    current = current.parentId ? byId.get(current.parentId) : undefined;
  }
  return undefined;
}

/** @param {TimelineRecord} record */
const stageName = (record) => (record.identifier ?? record.name ?? '').toLowerCase();

/**
 * @param {{
 *   policy: AdoPolicy,
 *   approval: import('./approval.mjs').Approval,
 *   run: AdoRun,
 *   timeline: TimelineRecord[],
 *   releaseTimeline?: TimelineRecord[],
 *   allowedToolsShas: readonly string[] | null,
 * }} input allowedToolsShas — список владельца (gate); null — Sign/Publish сверяют только с подтверждением.
 * @returns {string[]} ошибки; пусто — прогон соответствует подтверждению
 */
export function verifyRunProvenance({
  policy,
  approval,
  run,
  timeline,
  releaseTimeline = timeline,
  allowedToolsShas,
}) {
  /** @type {string[]} */
  const errors = [];
  const env = ENVIRONMENTS[approval.environment];
  if (run.pipeline?.id !== policy.pipelineId) errors.push('pipeline id is not the OTA pipeline');
  if (String(run.id) !== approval.buildId) errors.push('run id differs from approval');

  const repos = run.resources?.repositories ?? {};
  const self = repos.self;
  if (self?.repository?.fullName?.toLowerCase() !== policy.appRepository.toLowerCase()) {
    errors.push('self repository mismatch');
  }
  if (self?.refName !== env.branch) errors.push(`self ref must be ${env.branch}`);
  if (self?.version !== approval.appSha) errors.push('self version differs from approved app SHA');

  const tools = repos.tools;
  if (tools?.repository?.fullName?.toLowerCase() !== policy.toolsRepository.toLowerCase()) {
    errors.push('tools repository mismatch');
  }
  if (tools?.refName !== env.branch) errors.push(`tools ref must be ${env.branch}`);
  if (tools?.version !== approval.toolsSha) errors.push('tools version differs from approval');
  if (allowedToolsShas && !allowedToolsShas.includes(approval.toolsSha)) {
    errors.push('tools SHA is not in the owner allowlist');
  }
  const extraRepos = Object.keys(repos).filter((name) => name !== 'self' && name !== 'tools');
  if (extraRepos.length) errors.push(`unexpected repositories: ${extraRepos.join(',')}`);

  const params = run.templateParameters ?? {};
  if (params.environment !== approval.environment) errors.push('run parameter environment');
  if (params.platform !== approval.platform) errors.push('run parameter platform');
  if (params.operation !== approval.operation) errors.push('run parameter operation');
  if (params.expectRuntime !== approval.runtimeVersion) errors.push('run parameter expectRuntime');

  const prepareJob = timeline.find((r) => r.id === approval.prepareJobId);
  if (!prepareJob || prepareJob.type !== 'Job') {
    errors.push('approved Prepare job is not the current attempt in the timeline');
  } else {
    if (prepareJob.state !== 'completed' || prepareJob.result !== 'succeeded') {
      errors.push('approved Prepare job did not succeed');
    }
    const stage = stageOf(timeline, prepareJob);
    if (!stage || stageName(stage) !== PREPARE_STAGE) errors.push('approved job is not in Prepare');
  }
  const preparedJobs = timeline.filter((r) => {
    if (r.type !== 'Job') return false;
    const stage = stageOf(timeline, r);
    return stage !== undefined && stageName(stage) === PREPARE_STAGE;
  });
  if (preparedJobs.length !== 1) errors.push('Prepare must have exactly one job');

  const release = releaseTimeline.find((r) => r.type === 'Stage' && stageName(r) === RELEASE_STAGE);
  if (!release) errors.push('release stage not in timeline');
  else if (release.attempt !== approval.releaseStageAttempt) {
    errors.push('approval is for a different Release attempt');
  }
  return errors;
}

/**
 * Чтение Run и timeline текущего прогона. Токен — System.AccessToken (job / check).
 * @param {{ policy: AdoPolicy, buildId: string, token: string, fetchImpl?: typeof fetch }} input
 * @returns {Promise<{ run: AdoRun, timeline: TimelineRecord[] }>}
 */
export async function fetchRunContext({ policy, buildId, token, fetchImpl = fetch }) {
  return readRunContext(adoReader(policy, token, fetchImpl), buildId);
}

/** @param {import('./ado-evidence.mjs').AdoReader} ado @param {string} buildId */
export async function readRunContext(ado, buildId) {
  if (!/^\d{1,12}$/.test(buildId)) throw new Error('invalid buildId');
  const [run, timelineBody] = await Promise.all([
    ado
      .get(`pipelines/${ado.policy.pipelineId}/runs/${buildId}?api-version=7.1`)
      .then((r) => r.json()),
    ado.get(`build/builds/${buildId}/timeline?api-version=7.1`).then((r) => r.json()),
  ]);
  return {
    run: /** @type {AdoRun} */ (run),
    timeline: /** @type {{ records?: TimelineRecord[] }} */ (timelineBody).records ?? [],
  };
}
