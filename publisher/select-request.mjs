// @ts-check
import { execFileSync } from 'node:child_process';
import { ENVIRONMENTS, PLATFORMS } from '../lib/contract.mjs';
import { parseReleaseRequests, requestPath } from '../lib/release-request.mjs';
import { Refusal, requiredEnv, runCli } from './cli.mjs';

/** @param {NodeJS.ProcessEnv} env */
export function checkCiSource(env) {
  const branch = requiredEnv('BUILD_SOURCEBRANCH', env);
  const environment =
    branch === ENVIRONMENTS.staging.branch
      ? 'staging'
      : branch === ENVIRONMENTS.production.branch
        ? 'production'
        : null;
  if (!environment) throw new Refusal(`signed OTA is not allowed from ${branch}`);
  const reason = requiredEnv('BUILD_REASON', env);
  if (reason !== 'IndividualCI' && reason !== 'BatchedCI') {
    throw new Refusal(
      'signed OTA requires a protected-branch CI push, not a manually selected ref',
    );
  }
  return environment;
}

/** @param {string} checkout @param {NodeJS.ProcessEnv} env */
export function selectRequests(checkout, env) {
  const environment = checkCiSource(env);
  const sha = requiredEnv('BUILD_SOURCEVERSION', env);
  const git = (/** @type {string[]} */ args) =>
    execFileSync('git', ['-C', checkout, ...args], { encoding: 'utf8' });
  if (!/^[a-f0-9]{40}$/.test(sha) || git(['rev-parse', 'HEAD']).trim() !== sha) {
    throw new Refusal('app checkout does not match Build.SourceVersion');
  }
  const request = git(['show', `${sha}:${requestPath(environment)}`]);
  return { environment, requests: parseReleaseRequests(JSON.parse(request), environment) };
}

async function main() {
  const { requests } = selectRequests(requiredEnv('OTA_APP'), process.env);
  /** @param {string} name @param {string} value */
  const output = (name, value) =>
    console.log(`##vso[task.setvariable variable=${name};isOutput=true;isReadOnly=true]${value}`);
  for (const platform of PLATFORMS) {
    const request = requests[platform];
    output(`${platform}_selected`, request ? 'true' : 'false');
    if (!request) continue;
    output(`${platform}_operation`, request.operation);
    output(`${platform}_keyid`, request.keyid);
    output(`${platform}_runtime`, request.expectRuntime);
    if (request.operation === 'republish') {
      output(`${platform}_sourceBuild`, request.source.buildId);
      output(`${platform}_sourcePrepare`, request.source.prepareJobId);
      output(`${platform}_sourcePublish`, request.source.publishJobId);
    }
  }
}

runCli(import.meta.url, main);
