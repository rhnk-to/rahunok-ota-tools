// Значения для staging. Object ID подставляет владелец при развёртывании
// (docs/deploy/ota-self-hosted-runbook.md, «Развёртывание»); секретов здесь нет.
using 'main.bicep'

param environment = 'staging'
param adoProjectId = '<ADO project GUID>'
param adoPipelineId = 5
param signPrincipalId = '<object id: SP of ota-staging-sign>'
param publishPrincipalId = '<object id: SP of ota-staging-write>'
param deployPrincipalId = '<object id: SP of ota-staging-deploy>'
param signKeyNames = []
