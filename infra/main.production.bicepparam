// Значения для production. Object ID и GUID подставляет владелец при развёртывании
// (docs/deploy/ota-self-hosted-runbook.md, «Развёртывание»); секретов здесь нет.
using 'main.bicep'

param environment = 'production'
param adoProjectId = '<ADO project GUID>'
param adoPipelineId = 0
param toolsRepository = 'rhnk-to/rahunok-ota-tools'
param allowedToolsShas = ''
param signPrincipalId = '<object id: SP of ota-production-sign>'
param publishPrincipalId = '<object id: SP of ota-production-write>'
param deployPrincipalId = '<object id: SP of ota-production-deploy>'
param approvers = [
  { id: '<object id: BuildContext>', type: 'User' }
  { id: '<object id: DMYTRYSHEN>', type: 'User' }
]
param signKeyNames = []
