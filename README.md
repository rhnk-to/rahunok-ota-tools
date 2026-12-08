# Rahunok OTA: раздача, издатель, WIF gate, IaC

Реализация [проекта собственного сервера подписанных OTA](../docs/deploy/ota-self-hosted-design.md).
Эксплуатация — [runbook](../docs/deploy/ota-self-hosted-runbook.md).

| Каталог / команда                  | Что                                                                         | Права в рабочем контуре                                      |
| ---------------------------------- | --------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `server/`                          | Azure Function: `GET /manifest`, `GET /assets/<sha256>`                     | Blob Data Reader на `manifests`, `assets`                    |
| `gate/`                            | Azure Function: проверка CI, tools SHA, caller и актуального запроса до WIF | собственный host storage и очередь; нет доступа к OTA-данным |
| `publisher/select-request.mjs`     | Читает запрос из Git-коммита защищённой ветки                               | нет WIF                                                      |
| `publisher/prepare-descriptor.mjs` | Prepare: дескриптор и payload                                               | нет WIF                                                      |
| `publisher/sign.mjs`               | Проверка запроса, подпись Key Vault (RS256)                                 | `sign` на ключи среды, чтение `journal`                      |
| `publisher/publish.mjs`            | Проверка подписи и payload, журнал, CAS указателя, контрольный GET          | запись `manifests`, `assets`, `journal` без delete           |
| `publisher/registry-entry.mjs`     | Запись реестра по сертификату из Key Vault                                  | нет WIF                                                      |
| `registry/`                        | Доверенный реестр ключей и сертификатов                                     | —                                                            |
| `ado/`                             | Корневой `extends`-шаблон релиза и пайплайн деплоя раздачи                  | —                                                            |
| `infra/`                           | Bicep одной среды                                                           | —                                                            |

Выпуск начинается с изменения `ota-release/staging.json` или `ota-release/production.json`
в приложении. Файл перечисляет целевые платформы и задаёт `serial`, `operation`, `expectRuntime`,
`keyid` и, для `republish`, `source` с тремя IDs успешного выпуска ADO. Merge или fast-forward
от BuildContext либо DMYTRYSHEN в защищённую ветку заменяет ручной апрув. `staging` → `preview`,
`main` → `production`. Нет runtime-параметров или ручного апрува. Удаление либо замена записи
в защищённой ветке отзывает ещё не выполненный запрос; при срочном отзыве дополнительно отмените прогон.

Код — Node 22 ESM (`.mjs` с JSDoc-типами). `@azure/functions` нужен пакетам раздачи и gate.
Sign и Publish не устанавливают зависимости из npm: ZIP-распаковщик входит в проверенный tools
checkout, его SHA-256 сверяется перед загрузкой. CLI Prepare и реестра достаточно Node 22.

```bash
cd ota
npm ci
npm run typecheck
npm test
az bicep build --file infra/main.bicep --stdout >/dev/null
scripts/package-function.sh server server.zip
scripts/package-function.sh gate gate.zip
```

## Tools repo

Sign и Publish берут код только из защищённых `staging`/`main` репозитория `rhnk-to/rahunok-ota-tools`.
Его содержимое — этот каталог: `git subtree split --prefix=ota <commit>` из проверенного
коммита `dev`, затем продвижение в `staging`/`main` tools repo владельцем. При переносе сохранить
реальные записи `registry/` и публичные сертификаты; для каждой среды закрепить её `pipelineId`,
`githubConnectionId` и SHA-256 вызывающего YAML приложения. В настройках gate владелец закрепляет
те же значения и разрешённые tools SHA вне YAML. На sign/write обязательны Invoke Azure Function,
Required template и Branch control; Exclusive lock на write сериализует Release.
