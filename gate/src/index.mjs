// @ts-check
// Azure Functions HTTP check → host queue → ADO callback. No OTA data access.

import { app, output } from '@azure/functions';

import { isEnvironment } from '../../lib/contract.mjs';
import { evaluateCheck, parseCheckHeaders, postDecision, validateCheck } from './gate.mjs';

/** @param {string} name */
function setting(name) {
  const value = process.env[name];
  if (!value) throw new Error(`app setting ${name} is required`);
  return value;
}

const environment = setting('OTA_ENVIRONMENT');
if (!isEnvironment(environment)) throw new Error('OTA_ENVIRONMENT must be staging or production');

/** @type {import('./gate.mjs').GatePolicy} */
const policy = {
  environment,
  projectId: setting('OTA_ADO_PROJECT_ID'),
  ado: {
    organizationUrl: setting('OTA_ADO_ORGANIZATION_URL'),
    project: setting('OTA_ADO_PROJECT'),
    pipelineId: Number(setting('OTA_ADO_PIPELINE_ID')),
    appRepository: setting('OTA_APP_REPOSITORY'),
    toolsRepository: setting('OTA_TOOLS_REPOSITORY'),
    githubConnectionId: process.env.OTA_GITHUB_CONNECTION_ID ?? '',
    callerSha256: process.env.OTA_CALLER_SHA256 ?? '',
  },
  // Разрешённые SHA tools repo задаёт владелец вне app YAML; смена — изменение политики.
  allowedToolsShas: (process.env.OTA_ALLOWED_TOOLS_SHAS ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => /^[0-9a-f]{40}$/.test(s)),
};

const queue = output.storageQueue({ queueName: 'gate-checks', connection: 'GateQueue' });

app.http('check', {
  methods: ['POST'],
  authLevel: 'function',
  route: 'check',
  extraOutputs: [queue],
  handler: async (request, context) => {
    try {
      const check = parseCheckHeaders(request.headers, policy);
      context.extraOutputs.set(queue, check);
      context.log(`gate: queued check for run ${check.buildId}`);
      return { status: 200 };
    } catch (error) {
      context.warn(`gate: rejected call: ${error instanceof Error ? error.message : error}`);
      return { status: 400 };
    }
  },
});

app.storageQueue('evaluate', {
  queueName: 'gate-checks',
  connection: 'GateQueue',
  handler: async (message, context) => {
    const check = validateCheck(message, policy);
    let result;
    try {
      await evaluateCheck({ request: check, policy });
      result = /** @type {const} */ ('succeeded');
    } catch (error) {
      context.warn(
        `gate: run ${check.buildId} refused: ${error instanceof Error ? error.message : 'evaluation failed'}`,
      );
      result = /** @type {const} */ ('failed');
    }
    context.log(`gate: run ${check.buildId} ${result}`);
    await postDecision(check, result);
  },
});
