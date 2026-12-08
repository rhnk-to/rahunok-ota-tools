// @ts-check
// Запись реестра для владельца: печатает JSON-элемент `keys` по публичному сертификату
// (скачанному из Key Vault) и версии ключа. Ничего не пишет и не читает секретов.
//
//   node publisher/registry-entry.mjs --environment staging --platform ios \
//     --runtime <fingerprint нативной сборки> --keyid preview-ios-l1 \
//     --certificate registry/certs/preview-ios-l1.crt \
//     --vault-key-id https://kv-rhnkota-stg.vault.azure.net/keys/ota-preview-ios-l1/<version> \
//     --native-artifact 'ios-release run 1234, build 51'

import { X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';

import { ENVIRONMENTS, KEYID_RE, RUNTIME_RE, isPlatform } from '../lib/contract.mjs';
import { VAULT_KEY_ID_RE, certificateSha256, spkiSha256 } from '../lib/signing.mjs';
import { Refusal, environmentArg, runCli } from './cli.mjs';

async function main() {
  const { values } = parseArgs({
    options: {
      environment: { type: 'string' },
      platform: { type: 'string' },
      runtime: { type: 'string' },
      keyid: { type: 'string' },
      certificate: { type: 'string' },
      'vault-key-id': { type: 'string' },
      'native-artifact': { type: 'string' },
    },
    strict: true,
  });
  const environment = environmentArg(values.environment);
  if (!isPlatform(values.platform)) throw new Refusal('--platform must be ios or android');
  if (!values.runtime || !RUNTIME_RE.test(values.runtime)) throw new Refusal('--runtime: 40 hex');
  const channel = ENVIRONMENTS[environment].channel;
  const keyid = values.keyid ?? '';
  if (!KEYID_RE.test(keyid) || !keyid.startsWith(`${channel}-${values.platform}-`)) {
    throw new Refusal(`--keyid must look like ${channel}-${values.platform}-<line>`);
  }
  if (!values['vault-key-id'] || !VAULT_KEY_ID_RE.test(values['vault-key-id'])) {
    throw new Refusal('--vault-key-id must be a versioned Key Vault key URL');
  }
  if (!values.certificate || !values['native-artifact']) {
    throw new Refusal('--certificate and --native-artifact are required');
  }
  const x509 = new X509Certificate(await readFile(values.certificate));
  const entry = {
    environment,
    channel,
    runtimeVersion: values.runtime,
    platform: values.platform,
    keyid,
    vaultKeyId: values['vault-key-id'],
    certificate: `certs/${keyid}.crt`,
    certificateSha256: certificateSha256(x509),
    spkiSha256: spkiSha256(x509),
    notAfter: new Date(x509.validTo).toISOString(),
    nativeArtifact: values['native-artifact'],
  };
  console.log(JSON.stringify(entry, null, 2));
}

runCli(import.meta.url, main);
