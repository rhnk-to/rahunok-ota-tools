# Rahunok OTA: раздача, издатель, gate, IaC

Реализация [проекта собственного сервера подписанных OTA](../docs/deploy/ota-self-hosted-design.md).
Эксплуатация — [runbook](../docs/deploy/ota-self-hosted-runbook.md).

| Каталог                            | Что                                                            | Права в рабочем контуре                              |
| ---------------------------------- | -------------------------------------------------------------- | ---------------------------------------------------- |
| `server/`                          | Azure Function: `GET /manifest`, `GET /assets/<sha256>`        | Blob Data Reader на `manifests`, `assets`            |
| `gate/`                            | Invoke Azure Function check для ADO: подтверждение ↔ прогон    | Blob Data Reader на `approvals`                      |
| `publisher/prepare-descriptor.mjs` | Prepare: дескриптор и payload из `expo export`                 | нет                                                  |
| `publisher/sign.mjs`               | Sign: ответ, подпись Key Vault `sign` (RS256), проверка        | `sign` на ключи среды, чтение `approvals`, `journal` |
| `publisher/publish.mjs`            | Publish: ассеты, ответ, журнал, CAS указателя, контрольный GET | запись `manifests`, `assets`, `journal` без delete   |
| `publisher/approve.mjs`            | Подтверждение владельца для попытки Release                    | запись `approvals` (владелец)                        |
| `publisher/registry-entry.mjs`     | Запись реестра по сертификату из Key Vault                     | нет                                                  |
| `registry/`                        | Доверенный реестр ключей и сертификатов                        | —                                                    |
| `ado/`                             | Корневой `extends`-шаблон и пайплайн деплоя раздачи            | —                                                    |
| `infra/`                           | Bicep одной среды                                              | —                                                    |

Код — Node 22 ESM (`.mjs` с JSDoc-типами). `@azure/functions` нужен только пакетам Function.
Sign и Publish не устанавливают зависимости из npm: ZIP-распаковщик входит в проверенный tools
checkout, его SHA-256 сверяется перед загрузкой. CLI Prepare и реестра достаточно Node 22.

```bash
cd ota
npm ci
npm run typecheck
npm test                                   # подпись тестовыми ключами, MIME, CAS, отказы
az bicep build --file infra/main.bicep --stdout >/dev/null
scripts/package-function.sh server server.zip
```

## Tools repo

Sign и Publish берут код только из отдельного защищённого репозитория (`rhnk-to/rahunok-ota-tools`).
Его содержимое — этот каталог: `git subtree split --prefix=ota <commit>` из проверенного
коммита `dev`, затем push в `main` и `staging` tools repo. Источник истины для реестра —
tools repo; правки реестра здесь попадают в работу только после синхронизации и смены
разрешённого tools SHA в gate.
