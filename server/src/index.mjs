// @ts-check
// Azure Functions (Node v4, Flex Consumption): GET /manifest и GET /assets/<hash>.
// Managed identity приложения имеет только Storage Blob Data Reader на manifests и assets;
// доступа к Key Vault, журналу и подтверждениям у сервера нет (ota/infra).

import { app } from '@azure/functions';

import { BlobClient } from '../../lib/blob.mjs';
import { STORAGE_RESOURCE, managedIdentityToken } from '../../lib/tokens.mjs';
import { createHandlers } from './handlers.mjs';

app.setup({ enableHttpStream: true });

/** @param {string} name */
function setting(name) {
  const value = process.env[name];
  if (!value) throw new Error(`app setting ${name} is required`);
  return value;
}

const blob = new BlobClient({
  accountUrl: setting('OTA_STORAGE_ACCOUNT_URL'),
  getToken: managedIdentityToken({
    resource: STORAGE_RESOURCE,
    clientId: setting('OTA_IDENTITY_CLIENT_ID'),
  }),
});
const channels = new Set(setting('OTA_CHANNELS').split(','));
const handlers = createHandlers({ blob, channels });

/**
 * Без сырых заголовков, идентификаторов устройств и тел: только итог.
 * @param {import('@azure/functions').InvocationContext} context
 * @param {import('./handlers.mjs').OtaResponse} response
 */
function done(context, response) {
  context.log(`ota ${response.status} ${response.outcome}`);
  return { status: response.status, headers: response.headers, body: response.body };
}

app.http('manifest', {
  methods: ['GET'],
  authLevel: 'anonymous',
  route: 'manifest',
  handler: async (request, context) => done(context, await handlers.manifest(request.headers)),
});

app.http('assets', {
  methods: ['GET'],
  authLevel: 'anonymous',
  route: 'assets/{hash}',
  handler: async (request, context) =>
    done(context, await handlers.asset(request.params.hash ?? '')),
});
