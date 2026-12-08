import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Input: az bicep build --file infra/main.bicep --stdout
const arm = JSON.parse(readFileSync(0, 'utf8'));
const { variables } = arm;
const resources = Object.values(arm.resources);
const accountFor = (index) => `variables('hostApps')[${index}]`;
assert.deepEqual(variables.hostApps, ['server', 'gate']);
assert.deepEqual(variables.otaContainers, ['manifests', 'assets', 'journal']);
const accounts = resources.filter((r) => r.type === 'Microsoft.Storage/storageAccounts');
assert(
  accounts.some(
    (r) =>
      r.name.includes(accountFor('copyIndex()')) && r.properties.allowSharedKeyAccess === false,
  ),
);
const packages = resources.find(
  (r) => r.type.endsWith('/containers') && r.name.includes('package-'),
);
assert.equal(packages.name.split(accountFor('copyIndex()')).length, 3);

const assignments = resources.filter((r) => r.type === 'Microsoft.Authorization/roleAssignments');
const hostRoles = assignments.filter((r) => r.scope.includes('Microsoft.Storage/storageAccounts'));
assert.deepEqual(
  hostRoles.map((r) => [
    variables.hostApps.find((_, i) => r.scope.includes(accountFor(i))),
    /reference\('(server|gate)Identity'\)/.exec(r.properties.principalId)?.[1],
    /\.(\w+)\]$/.exec(r.properties.roleDefinitionId)?.[1],
  ]),
  [
    ['server', 'server', 'blobOwner'],
    ['gate', 'gate', 'blobOwner'],
    ['gate', 'gate', 'queueContributor'],
  ],
);
const deployment = (suffix) =>
  resources.find(
    (r) =>
      r.type === 'Microsoft.Resources/deployments' &&
      r.name.startsWith(`[format('ota-{0}-${suffix}'`),
  ).properties.parameters;
assert.match(deployment('server').hostStorageName.value, /hostApps'\)\[0\]/);
assert.match(deployment('gate').hostStorageName.value, /hostApps'\)\[1\]/);
assert.match(deployment('deploy-package-role').storageAccountName.value, /hostApps'\)\[0\]/);
assert.equal(deployment('deploy-package-role').containerName.value, 'package-server');
const deployRoles = assignments.filter((r) =>
  r.properties.principalId.includes("parameters('deployPrincipalId')"),
);
assert.equal(deployRoles.length, 1);
assert.match(
  deployRoles[0].scope,
  /resourceId\('Microsoft.Web\/sites', format\('func-\{0\}-\{1\}'/,
);
console.log(
  'Compiled ARM scopes: separate origin and gate host storage; deploy writes only the origin package',
);
