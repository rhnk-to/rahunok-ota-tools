# Собственный OTA-origin: инфраструктура, ключи, ADO, приёмка, диагностика

Эксплуатация решения из [проекта](ota-self-hosted-design.md). Код — [этот репозиторий](../../README.md).
Шаблоны tools берут из приложения запрос `ota-release/<env>.json`, экспорт `scripts/release/ota-export.sh`,
сертификаты `certs/ota/<keyid>.crt` и вызывающие YAML `azure-pipelines/ota-signed.yml` (preview) и
`azure-pipelines/ota-signed-production.yml` (production). Нативная сборка новой линии, публикация и
откат описаны в приватной документации приложения.

| Среда | Канал | Ветка app и tools | Домен | Ресурсная группа | Key Vault |
| --- | --- | --- | --- | --- | --- |
| staging | `preview` | `staging` | `ota.letsrealtalk.com` | `rg-rahunok-ota-stg` | `kv-rhnkota-stg` |
| production | `production` | `main` | `ota.rahunok.com` | `rg-rahunok-ota-prod` | `kv-rhnkota-prod` |

## Кто что может

| Identity | Права | Где выдаётся |
| --- | --- | --- |
| `id-rhnkota-{stg,prod}-server` (раздача) | чтение `manifests`, `assets`; собственное host/deployment storage | Bicep |
| `id-rhnkota-{stg,prod}-gate` (допуск WIF) | только свой host/package storage, очередь и метрики; нет доступа к OTA-данным или ключам | Bicep |
| `ota-<env>-sign` (WIF) | `sign` + чтение ключей среды (роль «OTA Key Signer» на каждый ключ), чтение `journal` | Bicep, `signKeyNames` |
| `ota-<env>-write` (WIF) | «OTA Blob Publisher» (read/write/add, **без delete**) на `manifests`, `assets`, `journal` | Bicep |
| `ota-<env>-deploy` (WIF) | Website Contributor на сайт раздачи, запись `package-server` | Bicep |

Account key и SAS не используются: у аккаунтов `allowSharedKeyAccess: false`.

Ограничения на агенты для Sign и Publish описаны в приватной документации приложения.

## 1. Развёртывание инфраструктуры

1. Создать группы ресурсов `rg-rahunok-ota-stg` и `rg-rahunok-ota-prod` в выбранном регионе.
2. В ADO создать ARM service connections с workload identity federation (без роли на подписку):
   `ota-staging-sign`, `ota-staging-write`, `ota-staging-deploy` и те же для `production`.
   Записать object ID их сервисных принципалов. Connections пока не авторизовать ни для одного
   пайплайна: порядок включения — §3.5.
3. Развернуть `infra/main.bicep` с `infra/main.<env>.bicepparam` (object ID подставляются при
   запуске, не коммитятся) по условиям §2. Поставляемые bicepparam не задают `allowedToolsShas`,
   `githubConnectionId`, `callerSha256`, у production и `adoPipelineId` (по умолчанию `0`), и
   `signKeyNames = []`: gate с такими app settings отказывает любому вызову (`gate policy is not
   enabled`, `gate/src/gate.mjs`). Закрытая policy gate не закрывает сами service connections:
   их закрывает порядок §3.5.

   Выход: `originDefaultHostName`, `customDomainVerificationId`, `gateDefaultHostName`,
   `dataStorageAccountUrl`, `keyVaultUri`. `…serverhost` и `…gatehost` изолированы друг от друга и `…data`.
4. DNS (до вшивания URL в сборку):
   - `ota.letsrealtalk.com` — `CNAME` на `originDefaultHostName`; `TXT asuid.ota` — `customDomainVerificationId`.
   - `ota.rahunok.com` — то же для production. Если зона на Cloudflare — запись DNS only (без прокси),
     иначе managed certificate не выпустится.
5. В портале на сайте раздачи: Custom domains → Add → App Service Managed Certificate (SNI).
   Привязка и её автообновление — у App Service, вне Bicep. Повторные развёртывания делать
   в incremental mode; не подставлять thumbprint и не применять Complete mode.
6. Раздача: пайплайн `ota-origin-deploy` (`ado/deploy-origin.yml` tools repo) с `environment`.
   Запускать после того, как на `ota-<env>-deploy` настроены ограничения §3.6.
   Пайплайн сам проверяет `204` для неизвестного runtime и `406` для неверного протокола.
7. Gate — код допуска к WIF — разворачивается отдельно от `ota-origin-deploy`: пакет
   `scripts/package-function.sh gate <zip>` устанавливается zip-деплоем в `func-rhnkota-gate-<stg|prod>`.

До создания ключей защитить tools repo по §3.1.

## 2. Ключи, ротация и повторное развёртывание: обязательные условия

Ключ — на тройку `(канал, runtime, платформа)`. Runtime (fingerprint) включает сертификат, поэтому
пара резервируется на нативную линию до сборки: `keyid` = `<канал>-<платформа>-<линия>`, имя ключа
Key Vault — `ota-<keyid>`. Продление сертификата в Key Vault не меняет вшитый X.509: ротация — новая
пара и новый бинарник.

- Имя ключа и `keyid` новые и никогда не переиспользуются. Имя, занятое активным или soft-deleted
  объектом Key Vault, присутствующее в `registry/registry.json` или в `registry/certs/`, — стоп.
  Политика сертификата (`infra/keyvault-certificate-policy.json`, `reuseKey: true`) при продлении
  сертификата сохраняет ту же ключевую пару.
- В registry хранится только версионированный `vaultKeyId`
  (`https://<vault>.vault.azure.net/keys/<имя>/<версия>`, `VAULT_KEY_ID_RE` в `lib/signing.mjs`),
  публичные метаданные и путь к `.crt` в `registry/certs/`. Приватный ключ не экспортируется
  (`exportable: false`).
- `.crt` добавляется в `registry/certs/` и в `certs/ota/` приложения без перезаписи существующих файлов.
- `signKeyNames` — явный проверенный набор активных разрешённых имён. Исключение имени из массива
  при Incremental-развёртывании не снимает уже выданную роль (`infra/modules/key-role.bicep`);
  отзыв роли — отдельное действие на точном scope ключа.
- Повторное развёртывание передаёт полный проверенный набор параметров среды `infra/main.bicep`:
  `environment`, `location`, `prefix`, `channels`, `adoOrganizationUrl`, `adoProject`, `adoProjectId`
  (GUID из `System.TeamProjectId`), `adoPipelineId`, `appRepository`, `toolsRepository`,
  `githubConnectionId`, `callerSha256`, `allowedToolsShas`, `signKeyNames` и object ID
  `signPrincipalId`, `publishPrincipalId`, `deployPrincipalId`. Пустое или непроверенное значение —
  стоп. Применение — только после полного what-if-плана, в котором объяснено каждое отличие.
  Модуль `infra/modules/function-app.bicep` задаёт в `siteConfig` целиком `appSettings`, а также
  `minTlsVersion`, `ftpsState` и `http20Enabled`; CORS и другие свойства сайта, не заданные
  шаблоном, сверяются на drift отдельно.
- Временные права людей выдаются и снимаются только для назначения, созданного этим запуском, по
  его ID; существующие назначения не трогаются.

Пошаговые процедуры пересматриваются и будут опубликованы после проверки на стенде.

## 3. Tools repo и ADO

1. `staging` и `main` обоих repos (`rahunok-rn`, `rahunok-ota-tools`) — доверенные ref среды:
   защищены от удаления и force-push. Выпуск идёт только из доверенного ref и только после
   проверок gate (п. 5).
2. Код OTA разрабатывается только в tools repo: PR в `staging`, проверка CI `check`, затем
   fast-forward `staging` в `main`. Каждый новый коммит в `staging` или `main` меняет tools SHA:
   до выпуска проверенный SHA добавляется в allowlist gate своей среды (п. 7).
3. GitHub connection должен видеть оба repo и разрешать ADO Source Providers API читать файлы
   приложения как по SHA, так и по защищённому ref токеном build identity. Определения выпуска с YAML CI triggers:
   - `ota-signed` (staging, существующий ID 5) → `azure-pipelines/ota-signed.yml`.
   - `ota-signed-production` (main, отдельный ID) → `azure-pipelines/ota-signed-production.yml`.

   Отдельно от выпуска — ручной `ota-origin-deploy` → `ado/deploy-origin.yml` в tools repo:
   `trigger: none`, `pr: none`, среда выбирается параметром `environment` при запуске.

   В одном ADO `trigger` фильтры ветки и пути образуют декартово произведение; отдельные
   определения нужны, чтобы каждый файл запускал только свою среду. Не включать Override YAML CI
   trigger и PR trigger в UI, не добавлять schedules или completion triggers. Проверить путь
   `process.yamlFilename` для ревизии определения именно данного прогона.
4. В **Project settings → Pipelines → Settings** включить **Limit variables that can be set at queue time**.
   Не разрешать override pipeline variables при запуске. У релизных YAML нет параметров запуска;
   защищённый шаблон принимает только CI push в ветку среды, а не ручной выбор ref или SHA tools.
5. Порядок включения `ota-<env>-sign` и `ota-<env>-write`. Закрытая policy gate не закрывает
   service connection: без check Invoke Azure Function её может использовать любой авторизованный
   пайплайн. Поэтому connections остаются без Pipeline permissions, а определения
   `ota-signed`/`ota-signed-production` — с выключенной обработкой новых запусков, пока на **обеих**
   connections не настроены все проверки ниже. Только после этого Pipeline permissions разрешают
   определение своей среды, и оно включается. На каждой connection:
   - Pipeline permissions — только определение своей среды (`ota-signed` или `ota-signed-production`).
   - Branch control — только `refs/heads/staging` или `refs/heads/main` соответственно.
   - Required template — repo `rhnk-to/rahunok-ota-tools`, ref `refs/heads/<та же ветка>`, путь `ado/ota-release.yml`.
   - Invoke Azure Function — `https://<gateDefaultHostName>/check`, ключ функции, Completion event **Callback**,
     Time between evaluations `0`. Заголовки:

     ```json
     { "Content-Type": "application/json", "PlanUrl": "$(system.CollectionUri)",
       "ProjectId": "$(system.TeamProjectId)", "HubName": "$(system.HostType)",
       "PlanId": "$(system.PlanId)", "JobId": "$(system.JobId)",
       "TaskInstanceId": "$(system.TaskInstanceId)", "AuthToken": "$(system.AccessToken)",
       "BuildId": "$(build.BuildId)" }
     ```

     Gate сверяет Build API (definition, CI reason, ветка и SHA) и Runs API (repo/ref, фактически
     выбранный tools SHA), проверенный caller, запрос из коммита прогона и записи на голове ветки.
     Принадлежность вызова сборке (`gate/src/gate.mjs`): для хаба `build` `orchestrationPlan.planId`
     сборки должен совпасть с `PlanId`; для хаба `checks` в timeline сборки должна быть незавершённая
     запись типа `Checkpoint*` с ID из множества `PlanId`, `JobId`, `TaskInstanceId`. Ручного approval нет.
   - На `ota-<env>-write` дополнительно Exclusive lock (`sequential` в шаблоне).
6. `ota-<env>-deploy`: Pipeline permissions — только `ota-origin-deploy`; Branch control — та же ветка tools repo.
   Отдельный job без WIF собирает пакет раздачи; deploy получает артефакт этого job,
   проверяет SHA-256 и только затем вызывает AzureCLI с WIF.
7. В `registry/registry.json` tools repo — только публичные данные. Запись ключа (её печатает
   `publisher/registry-entry.mjs`): `environment`, `channel`, `runtimeVersion`, `platform`, `keyid`,
   версионированный `vaultKeyId`, путь `certificate` (`certs/<keyid>.crt` относительно `registry/`), `certificateSha256`,
   `spkiSha256`, `notAfter`, `nativeArtifact`. Приватный ключ не экспортируется из Key Vault и не
   коммитится. В registry **и настройках gate** задать ID определения среды (`pipelineId` / `adoPipelineId`), GUID GitHub endpoint
   `githubConnectionId` и `callerSha256` — SHA-256 точных байтов проверенного YAML приложения.
   Отдельно задать `allowedToolsShas` в настройках gate (`OTA_ALLOWED_TOOLS_SHAS`, через запятую):
   только проверенные SHA tools, не значение из запуска или YAML. При изменении tools сначала
   проверить новый SHA и обновить allowlist; не оставлять старый SHA с уязвимым шаблоном.
   Настройки gate задаются только развёртыванием Bicep по условиям §2.
8. `rahunok-config`: `OTA_SENTRY_DSN` обязателен, `OTA_APP_STORE_URL` необязателен; значения
   общие для signed native и Prepare. Создать KV-linked `rahunok-ota-sentry` **только** с
   `sentry-auth-token`; разрешить группе только определения подписанной OTA, с Branch control
   `staging/main`. Не давать этим определениям доступ к другим группам релизных переменных.

## 4. Приёмка (блокирует включение; релизные IPA/APK, физические устройства)

Отрицательные сценарии — только на изолированном тестовом origin с тестовыми ключами.

| Сценарий | iOS | Android |
| --- | --- | --- |
| Embedded запускается без сети; публикация применяется с ожидаемым `Updates.updateId` | | |
| Republish прошлого экспорта поверх B даёт **новый** UUID | | |
| Неподписанный манифест, чужой ключ, правка JSON, правка байтов бандла/ассета не меняют `updateId` | | |
| `204` и ошибки сети/ассета не меняют `updateId` | | |
| Pending B + rollback: fetch `isRollBackToEmbedded`, офлайн-перезапуск — embedded | | |
| Директива другой платформы / runtime / канала (с более поздним `commitTime`) отклоняется по подписи | | |

Проверка ADO до включения: обе пары ветка/путь, PR и изменение чужого файла не запускают релиз;
fast-forward запускает релиз из конечного SHA. В изолированных контурах доказать отказ **до WIF**
при `Manual` с обычным ref и выбранной вручную версией tools, а также при CI с правильным ref,
но tools SHA вне allowlist. Проверить неверный ref, caller, отсутствие Required template и запрет
queue-time variables. Проверить, что Source Providers различает защищённый ref и SHA прогона,
а изменение/удаление записи на голове ветки отклоняет ожидающий Release; испытать отзыв после Sign.
Проверить `BuildArtifact.source`, несовпадение digest, republish после повтора Sentry и повтор CI
после поглощённого serial. Проверить индексацию `check` и `evaluate`, очередь `gate-checks` и callback
`TaskCompleted` на тот же план. Не отключать Invoke Azure Function, Branch control или Required template.

## 5. Диагностика

- Раздача пишет в Application Insights только статус и итог (`ota 204 no-release`), без заголовков клиента.
- `5xx` на `/manifest` — сбой хранилища или битый указатель, не «обновлений нет».
- Журнал публикаций: контейнер `journal` (`<channel>/<runtime>/<platform>/…`), читает Sign, пишет Publish.
