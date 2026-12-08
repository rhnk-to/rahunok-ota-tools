// @ts-check
import { ENVIRONMENTS } from './contract.mjs';

/**
 * @typedef {{ organizationUrl: string, project: string, pipelineId: number,
 *   appRepository: string, toolsRepository: string, githubConnectionId: string, callerSha256: string }} AdoPolicy
 * @typedef {{ id: number, pipeline?: { id?: number, revision?: number },
 *   resources?: { repositories?: Record<string, { repository?: { fullName?: string }, refName?: string, version?: string }> }
 * }} AdoRun
 * @typedef {{ id: string, parentId: string | null, type: string, identifier?: string | null,
 *   state?: string, result?: string | null, attempt?: number,
 *   previousAttempts?: { attempt: number, recordId: string, timelineId: string }[]
 * }} TimelineRecord
 */

export const PREPARE_STAGE = 'prepare';
export const RELEASE_STAGE = 'release';

/** @param {AdoPolicy} policy @param {AdoRun} run @param {import('./contract.mjs').EnvironmentName} environment @param {string} buildId */
export function verifyRun(policy, run, environment, buildId) {
  if (run.pipeline?.id !== policy.pipelineId || String(run.id) !== buildId)
    throw new Error('run does not match the registered pipeline id and build id');
  const repos = run.resources?.repositories ?? {};
  if (Object.keys(repos).length !== 2) throw new Error('unexpected run repositories');
  const branch = ENVIRONMENTS[environment].branch;
  for (const [alias, name] of /** @type {const} */ ([
    ['self', policy.appRepository],
    ['tools', policy.toolsRepository],
  ])) {
    const repo = repos[alias];
    if (repo?.repository?.fullName?.toLowerCase() !== name.toLowerCase())
      throw new Error(`${alias} repository mismatch`);
    if (repo.refName !== branch) throw new Error(`${alias} ref must be ${branch}`);
    if (!repo.version || !/^[a-f0-9]{40}$/.test(repo.version))
      throw new Error(`${alias} version must be a commit SHA`);
  }
  return {
    appSha: /** @type {string} */ (repos.self.version),
    toolsSha: /** @type {string} */ (repos.tools.version),
    appRef: branch,
  };
}

/**
 * @param {TimelineRecord[]} records @param {string} jobId
 * @param {string} stage @param {string[]} phases @param {number} [attempt]
 */
export function verifySuccessfulJob(records, jobId, stage, phases, attempt) {
  const job = records.find((r) => r.id === jobId && r.type === 'Job');
  const phase = job && records.find((r) => r.id === job.parentId && r.type === 'Phase');
  const parent = phase && records.find((r) => r.id === phase.parentId && r.type === 'Stage');
  if (
    parent?.identifier?.toLowerCase() !== stage ||
    !phases.includes(phase?.identifier?.toLowerCase() ?? '') ||
    (attempt !== undefined && parent?.attempt !== attempt) ||
    job?.state !== 'completed' ||
    job.result !== 'succeeded'
  ) {
    throw new Error(
      `${stage}: expected a successful ADO ${stage === RELEASE_STAGE ? 'Publish' : 'Prepare'} job of the selected attempt`,
    );
  }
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
