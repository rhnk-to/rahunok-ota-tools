# Rahunok OTA: раздача, издатель, WIF gate, IaC

Реализация [проекта собственного сервера подписанных OTA](docs/deploy/ota-self-hosted-design.md).
Эксплуатация — [runbook](docs/deploy/ota-self-hosted-runbook.md).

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
`keyid` и, для `republish`, `source` с тремя IDs успешного выпуска ADO. Выпуск запускает только
CI push этого файла в доверенный ref среды и проверки gate: `staging` → `preview`,
`main` → `production`. Нет runtime-параметров и ручного approval в ADO. Удаление либо замена записи
в защищённой ветке отзывает ещё не выполненный запрос; при срочном отзыве дополнительно отмените прогон.

Код — Node 22 ESM (`.mjs` с JSDoc-типами). `@azure/functions` нужен пакетам раздачи и gate.
Sign и Publish не устанавливают зависимости из npm: ZIP-распаковщик входит в проверенный tools
checkout, его SHA-256 сверяется перед загрузкой. CLI Prepare и реестра достаточно Node 22.

```bash
npm ci --ignore-scripts
npm run typecheck
npm test
node --input-type=module -e "import { loadRegistry } from './lib/registry.mjs'; await loadRegistry('registry/registry.json')"
az bicep build --file infra/main.bicep --stdout >/dev/null
scripts/package-function.sh server server.zip
scripts/package-function.sh gate gate.zip
```

## Разработка

Это единственное место разработки кода OTA. Изменения — PR в `staging`; CI `check`
(`.github/workflows/ci.yml`) на каждом PR и push в `staging` и `main` выполняет проверки из блока
выше, кроме упаковки, и `bash -n` для `scripts/*.sh`. После слияния PR
`staging` продвигается в `main` fast-forward. `ado/` (Required template закрепляет
`ado/ota-release.yml`) и `registry/` (доверенный реестр ключей) меняются отдельными PR.

Sign и Publish берут код только из защищённых `staging`/`main` этого репозитория. Любой новый
коммит меняет tools SHA: gate отклоняет выпуск, пока новый SHA не проверен и не добавлен
в `OTA_ALLOWED_TOOLS_SHAS` gate среды (`staging` → preview, `main` → production). Поэтому изменения
сливают одним PR между выпусками. В `registry/` только публичные данные: записи ключей с версионированным `vaultKeyId` и
публичные сертификаты `.crt`; приватные ключи не экспортируются из Key Vault;
для каждой среды закрепить её `pipelineId`, `githubConnectionId` и SHA-256 вызывающего YAML
приложения. В настройках gate закрепляются те же значения и разрешённые tools SHA вне YAML.
На sign/write обязательны Invoke Azure Function, Required template и Branch control; Exclusive lock
на write сериализует Release.
