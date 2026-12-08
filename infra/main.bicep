// Собственный OTA-origin одной среды: раздача, внешний WIF gate,
// приватный Blob, Key Vault для неэкспортируемых ключей и RBAC.
// Проект: docs/deploy/ota-self-hosted-design.md; порядок развёртывания — ota-self-hosted-runbook.md.
// Ключи и сертификаты Key Vault шаблон НЕ создаёт (data plane, решение владельца).
targetScope = 'resourceGroup'

@allowed(['staging', 'production'])
param environment string
param location string = resourceGroup().location
@description('Префикс имён (только строчные буквы и цифры).')
@minLength(3)
@maxLength(8)
param prefix string = 'rhnkota'

@description('Каналы, которые обслуживает origin этой среды.')
param channels string = environment == 'production' ? 'production' : 'preview'

// ── Независимая политика ADO gate ───────────────────────────────────────────
param adoOrganizationUrl string = 'https://dev.azure.com/rakhunok/'
param adoProject string = 'rahunok-rn'
@description('GUID проекта ADO (System.TeamProjectId).')
param adoProjectId string
@description('ID signed OTA определения этой среды; 0 закрывает допуск.')
param adoPipelineId int = 0
param appRepository string = 'rhnk-to/rahunok-rn'
param toolsRepository string = 'rhnk-to/rahunok-ota-tools'
@description('Разрешённые SHA tools repo через запятую — политика владельца, вне app YAML.')
param allowedToolsShas string = ''
@description('ADO GitHub service endpoint для чтения исходников приложения.')
param githubConnectionId string = ''
@description('SHA-256 точных байтов проверенного app caller YAML.')
param callerSha256 string = ''

// ── Учётные записи (object ID сервисных принципалов WIF connections) ──
@description('SP service connection ota-<env>-sign: только sign на ключи, чтение journal.')
param signPrincipalId string
@description('SP service connection ota-<env>-write: запись manifests/assets/journal без delete.')
param publishPrincipalId string
@description('SP service connection ota-<env>-deploy: деплой пакета раздачи, без доступа к OTA-данным.')
param deployPrincipalId string
@description('Имена ключей Key Vault этой среды, уже созданных владельцем; пусто — роль sign не выдаётся.')
param signKeyNames array = []

var short = environment == 'production' ? 'prod' : 'stg'
var tags = {
  app: 'rahunok-ota'
  environment: environment
}
var role = {
  blobReader: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
  blobContributor: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
  blobOwner: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b')
  queueContributor: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '974c5e8b-45b9-4653-ba55-5f855dd0fb88')
  websiteContributor: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'de139f84-1756-47ae-9be6-808fbbe84772')
  metricsPublisher: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
}

// ── Наблюдение ──────────────────────────────────────────────────────────────
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'log-${prefix}-${short}'
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-${prefix}-${short}'
  location: location
  kind: 'web'
  tags: tags
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logs.id
    DisableLocalAuth: true
  }
}

// ── OTA-данные: приватный Blob, без shared key, с версиями и soft delete ────
resource data 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'st${prefix}${short}data'
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_ZRS' }
  tags: tags
  properties: {
    accessTier: 'Hot'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    allowCrossTenantReplication: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    publicNetworkAccess: 'Enabled'
  }
}

resource dataBlob 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: data
  name: 'default'
  properties: {
    isVersioningEnabled: true
    changeFeed: { enabled: true, retentionInDays: 365 }
    deleteRetentionPolicy: { enabled: true, days: 90 }
    containerDeleteRetentionPolicy: { enabled: true, days: 90 }
  }
}

var otaContainers = ['manifests', 'assets', 'journal']

resource containers 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [for c in otaContainers: {
  parent: dataBlob
  name: c
  properties: { publicAccess: 'None' }
}]

// Защита от удаления аккаунта с OTA-данными и журналом.
resource dataLock 'Microsoft.Authorization/locks@2020-05-01' = {
  scope: data
  name: 'ota-data-no-delete'
  properties: {
    level: 'CanNotDelete'
    notes: 'OTA responses, assets and journal: published URLs must stay readable.'
  }
}

resource dataDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'ota-data-writes'
  scope: dataBlob
  properties: {
    workspaceId: logs.id
    logs: [
      { category: 'StorageWrite', enabled: true }
      { category: 'StorageDelete', enabled: true }
    ]
  }
}

// ── Host storage и пакеты развёртывания (отдельно от OTA-данных) ────────────
var hostApps = ['server', 'gate']
resource hosts 'Microsoft.Storage/storageAccounts@2023-05-01' = [for app in hostApps: {
  name: 'st${prefix}${short}${app}host'
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  tags: tags
  properties: {
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}]

resource hostBlobs 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = [for (_, i) in hostApps: {
  parent: hosts[i]
  name: 'default'
}]

resource packageContainers 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [for (app, i) in hostApps: {
  parent: hostBlobs[i]
  name: 'package-${app}'
  properties: { publicAccess: 'None' }
}]

// ── Identities приложений ───────────────────────────────────────────────────
resource serverIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${prefix}-${short}-server'
  location: location
  tags: tags
}

resource gateIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${prefix}-${short}-gate'
  location: location
  tags: tags
}

// ── Key Vault среды: только ключи OTA, RBAC, purge protection ───────────────
resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'kv-${prefix}-${short}'
  location: location
  tags: tags
  properties: {
    tenantId: tenant().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    publicNetworkAccess: 'Enabled'
  }
}

resource vaultDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'ota-vault-audit'
  scope: vault
  properties: {
    workspaceId: logs.id
    logs: [{ categoryGroup: 'audit', enabled: true }]
  }
}

// ── Пользовательские роли: sign без управления ключом, запись Blob без delete ──
resource signerRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'ota-key-signer')
  properties: {
    roleName: 'OTA Key Signer (${resourceGroup().name})'
    description: 'Sign with a registered Key Vault key and read its public part. No export, management or secrets.'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: []
        dataActions: [
          'Microsoft.KeyVault/vaults/keys/sign/action'
          'Microsoft.KeyVault/vaults/keys/read'
        ]
      }
    ]
  }
}

resource publisherRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'ota-blob-publisher')
  properties: {
    roleName: 'OTA Blob Publisher (${resourceGroup().name})'
    description: 'Read, list and create/overwrite blobs (conditional writes enforced by the publisher). No delete.'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: ['Microsoft.Storage/storageAccounts/blobServices/containers/read']
        dataActions: [
          'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'
          'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write'
          'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action'
        ]
      }
    ]
  }
}

// ── RBAC на контейнерах OTA-данных ──────────────────────────────────────────
// Кто: server — identity раздачи, sign/publish — SP service connections.
var containerGrants = [
  // Раздача: только чтение ответов и ассетов.
  { container: 'manifests', who: 'server', role: role.blobReader }
  { container: 'assets', who: 'server', role: role.blobReader }
  // Sign: журнал (монотонность времени и serial), без записи.
  { container: 'journal', who: 'sign', role: role.blobReader }
  // Publish: запись без delete.
  { container: 'manifests', who: 'publish', role: publisherRole.id }
  { container: 'assets', who: 'publish', role: publisherRole.id }
  { container: 'journal', who: 'publish', role: publisherRole.id }
]

module containerRoles 'modules/container-role.bicep' = [for (g, i) in containerGrants: {
  name: 'ota-${short}-container-role-${i}'
  params: {
    storageAccountName: data.name
    containerName: g.container
    principalId: g.who == 'server'
      ? serverIdentity.properties.principalId
      : g.who == 'sign' ? signPrincipalId : publishPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: g.role
  }
  dependsOn: [containers]
}]

// ── RBAC host storage, мониторинга и деплоя ──────────────────────────────────
resource serverHostRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: hosts[0]
  name: guid(hosts[0].id, serverIdentity.id, role.blobOwner)
  properties: {
    principalId: serverIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.blobOwner
  }
}

resource gateHostRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: hosts[1]
  name: guid(hosts[1].id, gateIdentity.id, role.blobOwner)
  properties: {
    principalId: gateIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.blobOwner
  }
}

resource gateQueueRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: hosts[1]
  name: guid(hosts[1].id, gateIdentity.id, role.queueContributor)
  properties: {
    principalId: gateIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.queueContributor
  }
}

// Деплой: только пакет раздачи.
module deployPackageRole 'modules/container-role.bicep' = {
  name: 'ota-${short}-deploy-package-role'
  params: {
    storageAccountName: hosts[0].name
    containerName: 'package-server'
    principalId: deployPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.blobContributor
  }
  dependsOn: [packageContainers[0]]
}

resource serverMetrics 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: insights
  name: guid(insights.id, serverIdentity.id, role.metricsPublisher)
  properties: {
    principalId: serverIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.metricsPublisher
  }
}

resource gateMetrics 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: insights
  name: guid(insights.id, gateIdentity.id, role.metricsPublisher)
  properties: {
    principalId: gateIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.metricsPublisher
  }
}

// ── Приложения ──────────────────────────────────────────────────────────────
module server 'modules/function-app.bicep' = {
  name: 'ota-${short}-server'
  params: {
    name: 'func-${prefix}-${short}'
    location: location
    tags: tags
    identityId: serverIdentity.id
    identityClientId: serverIdentity.properties.clientId
    hostStorageName: hosts[0].name
    deploymentContainerName: 'package-server'
    appInsightsConnectionString: insights.properties.ConnectionString
    appSettings: {
      OTA_STORAGE_ACCOUNT_URL: 'https://${data.name}.blob.${az.environment().suffixes.storage}'
      OTA_IDENTITY_CLIENT_ID: serverIdentity.properties.clientId
      OTA_CHANNELS: channels
    }
  }
  dependsOn: [packageContainers[0], serverHostRole]
}

module gate 'modules/function-app.bicep' = {
  name: 'ota-${short}-gate'
  params: {
    name: 'func-${prefix}-gate-${short}'
    location: location
    tags: tags
    identityId: gateIdentity.id
    identityClientId: gateIdentity.properties.clientId
    hostStorageName: hosts[1].name
    deploymentContainerName: 'package-gate'
    appInsightsConnectionString: insights.properties.ConnectionString
    appSettings: {
      OTA_ENVIRONMENT: environment
      OTA_ADO_ORGANIZATION_URL: adoOrganizationUrl
      OTA_ADO_PROJECT: adoProject
      OTA_ADO_PROJECT_ID: adoProjectId
      OTA_ADO_PIPELINE_ID: string(adoPipelineId)
      OTA_APP_REPOSITORY: appRepository
      OTA_TOOLS_REPOSITORY: toolsRepository
      OTA_GITHUB_CONNECTION_ID: githubConnectionId
      OTA_CALLER_SHA256: callerSha256
      OTA_ALLOWED_TOOLS_SHAS: allowedToolsShas
      GateQueue__queueServiceUri: 'https://${hosts[1].name}.queue.${az.environment().suffixes.storage}'
      GateQueue__credential: 'managedidentity'
      GateQueue__clientId: gateIdentity.properties.clientId
    }
  }
  dependsOn: [packageContainers[1], gateHostRole, gateQueueRole]
}

resource serverSite 'Microsoft.Web/sites@2024-11-01' existing = {
  name: 'func-${prefix}-${short}'
  dependsOn: [server]
}

resource deployServerRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: serverSite
  name: guid(resourceGroup().id, 'func-${prefix}-${short}', deployPrincipalId)
  properties: {
    principalId: deployPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.websiteContributor
  }
}

// ── Sign на зарегистрированные ключи (после их создания владельцем) ─────────
module keyRoles 'modules/key-role.bicep' = [for keyName in signKeyNames: {
  name: 'ota-${short}-key-role-${keyName}'
  params: {
    keyVaultName: vault.name
    keyName: keyName
    principalId: signPrincipalId
    roleDefinitionId: signerRole.id
  }
}]

output originDefaultHostName string = server.outputs.defaultHostName
output customDomainVerificationId string = server.outputs.customDomainVerificationId
output gateDefaultHostName string = gate.outputs.defaultHostName
output dataStorageAccountUrl string = 'https://${data.name}.blob.${az.environment().suffixes.storage}'
output keyVaultUri string = vault.properties.vaultUri
output serverIdentityPrincipalId string = serverIdentity.properties.principalId
