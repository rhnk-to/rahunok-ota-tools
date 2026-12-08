// @ts-check
// Entra-токены без секретов в коде: managed identity на Azure Functions и `az` CLI
// внутри AzureCLI@2 (WIF service connection) в ADO. Токен кэшируется до истечения.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

export const STORAGE_RESOURCE = 'https://storage.azure.com/';
export const VAULT_RESOURCE = 'https://vault.azure.net';

const REFRESH_MARGIN_MS = 5 * 60 * 1000;

/**
 * @param {() => Promise<{ token: string, expiresAt: number }>} acquire
 * @returns {() => Promise<string>}
 */
export function cachedToken(acquire) {
  /** @type {{ token: string, expiresAt: number } | null} */
  let current = null;
  /** @type {Promise<{ token: string, expiresAt: number }> | null} */
  let pending = null;
  return async () => {
    if (current && current.expiresAt - REFRESH_MARGIN_MS > Date.now()) return current.token;
    pending ??= acquire().finally(() => {
      pending = null;
    });
    current = await pending;
    return current.token;
  };
}

/**
 * Managed identity Functions (IDENTITY_ENDPOINT / IDENTITY_HEADER). clientId —
 * user-assigned identity приложения: роль только у неё.
 * @param {{ resource: string, clientId: string, env?: NodeJS.ProcessEnv, fetchImpl?: typeof fetch }} options
 */
export function managedIdentityToken({ resource, clientId, env = process.env, fetchImpl = fetch }) {
  return cachedToken(async () => {
    const endpoint = env.IDENTITY_ENDPOINT;
    const header = env.IDENTITY_HEADER;
    if (!endpoint || !header) throw new Error('managed identity endpoint is not available');
    const query = new URLSearchParams({
      resource,
      'api-version': '2019-08-01',
      client_id: clientId,
    });
    const response = await fetchImpl(`${endpoint}?${query}`, {
      headers: { 'x-identity-header': header },
      signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) throw new Error(`managed identity token: HTTP ${response.status}`);
    const body = /** @type {{ access_token?: string, expires_on?: string | number }} */ (
      await response.json()
    );
    if (!body.access_token) throw new Error('managed identity token: empty');
    return { token: body.access_token, expiresAt: Number(body.expires_on) * 1000 };
  });
}

const execFileAsync = promisify(execFile);

/**
 * Токен текущего входа `az` (AzureCLI@2 с WIF). Не печатается и не уходит в окружение.
 * @param {string} resource
 */
export function azCliToken(resource) {
  return cachedToken(async () => {
    const { stdout } = await execFileAsync(
      'az',
      ['account', 'get-access-token', '--resource', resource, '--output', 'json'],
      { maxBuffer: 1 << 20 },
    );
    const body = /** @type {{ accessToken?: string, expires_on?: number }} */ (JSON.parse(stdout));
    if (!body.accessToken) throw new Error('az account get-access-token: empty token');
    const expiresAt = body.expires_on ? body.expires_on * 1000 : Date.now() + 10 * 60 * 1000;
    return { token: body.accessToken, expiresAt };
  });
}
