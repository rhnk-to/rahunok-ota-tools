// Значения для staging. Object ID и GUID подставляет владелец при развёртывании
// (docs/deploy/ota-self-hosted-runbook.md, «Развёртывание»); секретов здесь нет.
using 'main.bicep'

param environment = 'staging'
param adoProjectId = '<ADO project GUID>'
param adoPipelineId = 0
param toolsRepository = 'rhnk-to/rahunok-ota-tools'
param allowedToolsShas = ''
param signPrincipalId = '<object id: SP of ota-staging-sign>'
param publishPrincipalId = '<object id: SP of ota-staging-write>'
param deployPrincipalId = '<object id: SP of ota-staging-deploy>'
param approvers = [
  { id: '<object id: BuildContext>', type: 'User' }
  { id: '<object id: DMYTRYSHEN>', type: 'User' }
]
param signKeyNames = []
