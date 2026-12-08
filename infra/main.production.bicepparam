// Значения для production. Object ID подставляет владелец при развёртывании
// (docs/deploy/ota-self-hosted-runbook.md, «Развёртывание»); секретов здесь нет.
using 'main.bicep'

param environment = 'production'
param adoProjectId = '<ADO project GUID>'
param signPrincipalId = '<object id: SP of ota-production-sign>'
param publishPrincipalId = '<object id: SP of ota-production-write>'
param deployPrincipalId = '<object id: SP of ota-production-deploy>'
param signKeyNames = []
