// @ts-check
import { isDeepStrictEqual } from 'node:util';
import { fetchAppFile } from './ado-evidence.mjs';
import { ENVIRONMENTS, PLATFORMS } from './contract.mjs';
import { parseReleaseRequests, requestPath } from './release-request.mjs';

/**
 * @param {import('./ado-evidence.mjs').AdoReader} ado
 * @param {import('./contract.mjs').EnvironmentName} environment
 * @param {string} commitOrBranch
 */
export async function readAppRequests(ado, environment, commitOrBranch) {
  const bytes = await fetchAppFile(ado, commitOrBranch, `/${requestPath(environment)}`);
  return parseReleaseRequests(JSON.parse(bytes.toString('utf8')), environment);
}

export class RequestRevokedError extends Error {}

/**
 * The protected branch head, not the run's checkout, is the current authorization.
 * A missing file or a failed lookup also fails closed.
 * @param {import('./ado-evidence.mjs').AdoReader} ado
 * @param {import('./contract.mjs').EnvironmentName} environment
 * @param {import('./release-request.mjs').ReleaseRequests} selected
 */
export async function assertActiveRequests(ado, environment, selected) {
  const ref = ENVIRONMENTS[environment].branch;
  const current = await readAppRequests(ado, environment, ref);
  for (const platform of PLATFORMS) {
    if (selected[platform] && !isDeepStrictEqual(selected[platform], current[platform])) {
      throw new RequestRevokedError(`OTA ${platform} request was removed or changed on ${ref}`);
    }
  }
}
