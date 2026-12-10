# Собственный сервер подписанных OTA для Rahunok

Техническая спецификация кода и шаблонов этого репозитория: HTTP-протокол раздачи, подпись и
экспортируемые байты, развёрнутая Azure-схема и гарантии gate. История решений и принятые риски —
в приватном репозитории приложения.

Раздача — Azure Functions Flex Consumption + приватный Blob Storage. Azure DevOps (ADO) подписывает
манифесты и директивы при публикации неэкспортируемым RSA-ключом Azure Key Vault; origin не получает
ни ключа, ни права `sign`.

## Контракт Expo Updates SDK 58

Основа: [Expo Updates v1](https://docs.expo.dev/technical-specs/expo-updates-1/), [Expo SFV v0](https://docs.expo.dev/technical-specs/expo-sfv-0/), `expo-updates` **58.0.21** ([iOS FileDownloader][ios-downloader], [Android FileDownloader][android-downloader]), [пример сервера][example-manifest] и [его генератор][example-helper]. У примера подпись на запрос и файловый каталог; копировать это не нужно.

| Элемент | Контракт для Rahunok |
| --- | --- |
| Запрос манифеста | `GET` на вшитый `updates.url`. `expo-protocol-version: 1`, `Accept` (оба клиента принимают `multipart/mixed` и JSON), `expo-platform: ios` / `android`, `expo-runtime-version` (fingerprint из сборки), `expo-channel-name` (наш заголовок из `updates.requestHeaders`), `expo-expect-signature` (Expo SFV с `sig`, `keyid` и `alg`). `expo-current-update-id` и `expo-embedded-update-id` — подсказки, если есть. Это не учётные данные. |
| Выбор ответа | Выбрать актуальный для точного `(channel, runtimeVersion, platform)` и ожидаемого `keyid` / `alg`. Не подставлять соседнюю платформу, runtime или канал. Неизвестный корректный runtime / отсутствующее обновление — `204`, а не ошибка; недопустимые параметры — `400` или `404`; неподдерживаемый `Accept` / версия протокола — `406`. При несовпадении параметров подписи не выдавать неподписанный манифест. Если `expo-current-update-id` совпал с текущим манифестом, `204` отдаётся без чтения объекта ответа. Когда объект нужен для ответа, сбой хранилища или пропажа объекта, на который указывает `current`, — `5xx`, не нормальный `204`. |
| Заголовки ответа | `expo-protocol-version: 1`, `expo-sfv-version: 0`, `Cache-Control: private, no-store` (спецификация рекомендует `private, max-age=0`; для подвижного указателя исключаем хранение). `expo-manifest-filters` — SFV-словарь фильтров локально сохранённых OTA по `metadata`; `expo-server-defined-headers` — SFV-словарь заголовков, которые клиент сохраняет и пришлёт снова. В новом контуре словари пустые: не вводить фильтры или персистентные заголовки в роутинг и не использовать их для авторизации. |
| Манифест | `200 multipart/mixed; boundary=…`: part `Content-Disposition: form-data; name="manifest"`, `Content-Type: application/json; charset=utf-8`, `expo-signature` на part. JSON: уникальный UUID `id`, ISO 8601 `createdAt` (порядок по времени), `runtimeVersion`, `launchAsset`, `assets`, `metadata`, `extra`. Для каждого файла — `key`, `contentType`, абсолютный `url`, SHA-256 `hash` в base64url, для обычных ассетов — `fileExtension` с точкой. Допустима JSON-форма (`application/expo+json` или `application/json`, подпись в HTTP-заголовке), но она не несёт директив; для нашего клиента достаточно multipart. |
| Директивы | В `multipart/mixed` part `name="directive"`, JSON и своя `expo-signature`. `{"type":"rollBackToEmbedded","parameters":{"commitTime":"…"}}` возвращает приложение на встроенный бандл. Пока rollback активен, каждый совместимый запрос получает подписанную директиву, **даже при `current == embedded`**: `expo-current-update-id` обозначает запущенную версию, а не содержимое кэша. Повтор с уже применённым временем отсеет SDK. SDK также понимает подписанный `{"type":"noUpdateAvailable"}`; для настоящего no-op (например, клиент уже на текущем обычном OTA) достаточно `204` с общими заголовками, без тела/`Content-Type`. `204` не отзывает скачанный OTA. |
| Ассеты | Неизменяемые HTTPS URL по SHA-256 содержимого, `Content-Type` по экспорту, `Cache-Control: public, max-age=31536000, immutable` для успешной выдачи. Полный файл без delta-патчей; допустимо обычное HTTP-сжатие без изменения декодированных байтов. Не перезаписывать и не удалять по опубликованным URL, пока их могут запрашивать поддерживаемые сборки; не кэшировать `404`/`5xx`. `extensions` part для `assetRequestHeaders` предусмотрен протоколом, но здесь не нужен: ассеты публично читаются, без временных ссылок и заголовков доступа. |

`extra.expoClient` необязателен для протокола; издатель включает в подписанное тело проверенную публичную конфигурацию того же флейвора. В `key` сохранять идентичность ассета, ожидаемую сборщиком и клиентом (сверить `assetmap` и Metro asset keys); не заменять её произвольно на `hash`/URL. `hash` обязателен **в нашем издателе** и для JS/Hermes-бандла, и для всех ассетов, даже если схема протокола допускает отсутствие поля.

### Подпись и упаковка ответа

SDK проверяет **точные UTF-8 байты JSON part** (`manifest` или `directive`), а не HTTP-заголовки, MIME-границы, `extensions` или запрос. Формат: `expo-signature: sig="<обычный Base64>", keyid="<Expo keyid>", alg="rsa-v1_5-sha256"`. `sig` — строковое поле SFV; это не JWS, не base64url и не SFV byte sequence. Ассеты защищены хэшами **внутри** подписанного тела; клиент сверяет скачанные байты. Это две разные операции. **Подпись:** JSON part сериализуется один раз, подписываются его точные UTF-8 байты. **Упаковка:** готовая часть с заголовком `expo-signature` один раз собирается в multipart; итоговые байты сохраняются вместе с `Content-Type`/boundary и раздаются без повторного `JSON.stringify`, правки JSON, подстановки `Host` или подмены asset URL (`lib/response.mjs`).

Платформа меняет `launchAsset` и список ассетов; runtime входит в тело манифеста; канал определяет, **какой** релиз выдать. Всё это известно при публикации: отдельный UUID и объект ответа на каждую тройку, фиксированные абсолютные URL и дата. `Accept`, версия протокола и ожидаемый ключ выбирают готовый формат; ID запущенной версии может сократить ответ на обычной раздаче, но не при активном rollback. Время rollback фиксируется при публикации директивы, не на каждом запросе. На запросе нужны проверка заголовков, выбор объекта и чтение байтов, **не приватный ключ, генерация манифеста или доступ к ADO**.

## Публикация и откат из ADO

**Условие выпуска:** запрос `ota-release/<среда>.json` в доверенном ref среды (`staging` → preview,
`main` → production) и успешные проверки gate до WIF. Других подтверждений в ADO нет.

1. **Prepare** без WIF читает `ota-release/<среда>.json` из точного CI-коммита. Запрос явно называет
   целевые платформы и последовательный `serial` для каждой. Раздельные ADO definitions фильтруют
   пары ветка/путь; PR, ручной запуск, другая ветка или другой файл не выпускают OTA. Prepare вызывает
   экспорт приложения `scripts/release/ota-export.sh` с `--app-env`, `--platform`, `--keyid`,
   `--expect-runtime` и публичными переменными из ADO (`ado/ota-release.yml`). Требования к этому
   экспорту, а не гарантии tools: без EAS и `.env` (`EXPO_OFFLINE=1`, `EXPO_NO_DOTENV=1`) и сверка
   fingerprint со сборкой по `--expect-runtime`, а не со списком на origin. Prepare передаёт артефакты по `System.JobId`
   и SHA-256 дескриптора через output переменную доверенного шага. Source maps уходят в отдельный
   Sentry job со своим доступом.
2. **Sign** на отдельной Microsoft-hosted VM сверяет ветку, метаданные ADO Run и текущую попытку
   Prepare из timeline, производителя и digest артефакта, входы из самого GitHub-коммита и ключ
   с реестром. Не читает payload, не исполняет код приложения и не устанавливает npm-пакеты.
   Собирает JSON ответа с origin из реестра, новым UUID и временем позже журнала, подписывает
   точные UTF-8 байты этой JSON-части, затем упаковывает её в multipart и проверяет подпись
   в готовом ответе по сертификату реестра. Серийные номера не больше уже поглощённого — без подписи.
3. **Publish** на другой hosted VM повторяет сверку дескриптора с входами, проверяет подпись и
   пересчитывает хэши payload; `rollback-embedded` не получает payload. Пишет ассеты по хэшам,
   ответ, журнал и резервирует serial условной записью до CAS. CAS меняет указатель тройки с
   `If-Match` на предыдущий ETag (или `If-None-Match: *`); обе платформы не меняются атомарно
   как пара. При конфликте или неопределённом результате сверить версии Blob и `operationId`;
   контрольный GET после CAS подтверждает ответ, а не факт единственной записи. Outcome ADO и
   журнал хранят ref/SHA приложения, SHA tools, run/Prepare/Publish IDs, serial, digest,
   версию ключа и состояние операции.

**Граница допуска:** `Branch control` на sign/write ограничивает связанные refs веткой среды;
`Required template` закрепляет tools repo/ref и путь `ado/ota-release.yml`, а на write
`Exclusive lock` сериализует Release. Отдельная Azure Function до WIF сверяет definition и CI
reason из Build API, принадлежность вызова сборке, фактический tools SHA из Runs API с allowlist
в настройках gate, caller pin и текущий файл запроса. Принадлежность вызова: для хаба `build`
`orchestrationPlan.planId` сборки равен `PlanId` вызова; для хаба `checks` в timeline сборки есть
незавершённая запись типа `Checkpoint*` с ID из множества `PlanId`, `JobId`, `TaskInstanceId`.
Параметры запуска и queue-time overrides недоступны. Publish имеет только Blob read/write/add без
delete, Sign — подпись Key Vault и чтение журнала,
deploy — Website Contributor на сайт раздачи и запись в контейнер `package-server`; gate не читает OTA-данные и не имеет доступа к ключам. Sign/Publish не
checkout-ят приложение и повторно сверяют запись на голове ветки. Отзыв не атомарен с Blob CAS:
для срочного отзыва также отменить прогон.

**Источник для republish — ADO, а не Blob.** Подтверждение успешного исходного Publish и Prepare
берётся из ADO (timeline и артефакты), а не из outcome в Blob: write identity может его переписать.

**Вернуть предыдущий хороший OTA:** закоммитить `republish` с новым serial и IDs сохранённого успешного Publish/Prepare в ADO. Сверить происхождение артефактов, канал/platform/runtime и хэши. Те же байты получают **новый UUID, более поздний `createdAt` и новую подпись**; клиент с плохим новым OTA обычно не выберет старый манифест ([iOS][ios-selection], [Android][android-selection]). Если исходного артефакта нет, подготовить проверенное исправление в защищённой ветке или сделать rollback на embedded.

**Вернуть встроенный бандл:** поставить подписанный `rollBackToEmbedded` вместо манифеста для нужной тройки. `commitTime` должен быть строго позже **всех ранее доступных** OTA и rollback этой тройки, включая B, уже сохранённый на клиенте, но ещё не запущенный. SDK проверяет время/фильтры и сохраняет новое время embedded в локальной БД при **fetch**, не при check ([iOS][ios-rollback], [Android][android-rollback]); следующий исправный OTA датировать позже директивы. Не снимать директиву по первому успешному запуску: держать её до замены подписанным исправлением. Директива меняет локальный выбор версии, а не гарантирует удаление B с диска; устройство без успешного fetch всё ещё может запустить B офлайн.

## Azure: Functions + Blob Storage

- **Раздача.** HTTP Function на [Flex Consumption](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-plan) читает приватный Blob Storage (Hot) через managed identity с `Storage Blob Data Reader` на нужных контейнерах. Отдельные приложения и доступы для `staging` и `production`, deployment package и host storage отдельно от OTA-данных. Публичные `/manifest` и `/assets/<hash>` на стабильных HTTPS-хостах; сначала отдавать полные файлы из Blob через [HTTP streaming](https://learn.microsoft.com/en-us/azure/azure-functions/node-http-stream), без чтения всего файла в память. Контейнер Blob для указателей/манифестов не делать публичным; не отдавать SAS в манифестах. CAS — [условная запись с `If-Match` в primary Blob endpoint](https://learn.microsoft.com/en-us/azure/storage/blobs/concurrency-manage), без SQL и без чтения указателя с геореплики.
- **Доступ.** Отдельные [ADO service connections](https://learn.microsoft.com/en-us/azure/devops/pipelines/library/service-endpoints) с workload identity federation для каждой среды и роли: только Publish пишет Blob без delete, только Sign имеет `sign` на зарегистрированные ключи. Required template и Branch control на обеих connections, Exclusive lock на write. Без account key, `listKeys` или копии write credential в variable group. Деплой — отдельной identity; managed identity origin не имеет доступа к Vault и не пишет OTA.

### Неэкспортируемый ключ Key Vault

Ключ подписи не хранится как экспортируемый секрет. Для каждой тройки до сборки бинарника генерируется **новый неэкспортируемый RSA-ключ** с [самоподписанным X.509 в Key Vault](https://learn.microsoft.com/en-us/azure/key-vault/certificates/about-certificates), key usage `DigitalSignature` и EKU Code Signing (`1.3.6.1.5.5.7.3.3`). Expo `keyid` — метка встроенной конфигурации, не идентификатор `kid` Key Vault. Публичный сертификат должен соответствовать закреплённой версии ключа.

**Алгоритмы совместимы.** [Key Vault `RS256`](https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys-details#signverify-1) — RSASSA-PKCS1-v1_5 с SHA-256, тот же алгоритм, который Expo называет `rsa-v1_5-sha256`. Для REST [`sign`](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/sign/sign) ADO хэширует UTF-8 байты один раз, отправляет 32-байтный digest в base64url, декодирует base64url-ответ Vault в байты и кладёт обычный padded Base64 в SFV `sig`. Не использовать `PS256`, `RSA1_5` (шифрование) или JWT. Sign имеет только `sign` на зарегистрированные Key Vault keys своей среды (и `get` публичной части, если нужен), без `secrets/get` для рабочего контура, без управления/экспорта ключа. Отзыв этой роли останавливает новые подписи, но не аннулирует ранее подписанные ответы. Проверять локальным верификатором и на обоих SDK.

## Свойства подписи и ключей

**Отдельная ключевая пара на тройку `(channel, runtimeVersion, platform)`.** Уникальность ключа проверяется по SHA-256 SPKI: реестр отклоняет повтор SPKI, `keyid` или тройки (`lib/registry.mjs`).

Ключ резервируется заранее для целевого флейвора, платформы и новой нативной линии; нативной сборке и `runtimeversion:resolve` явно передаётся один и тот же выбор публичного сертификата. Не выводить сертификат из fingerprint: сертификат сам в него входит. После сборки доверенный реестр связывает тройку с SHA-256 сертификата, **SHA-256 DER-кодированного `SubjectPublicKeyInfo` (SPKI)**, `notAfter`, версией Key Vault key и нативным артефактом. Уникальность ключа на тройку проверять по SPKI, а не по всему X.509: перевыпуск с `ReuseKeyOnRenewal` сохраняет тот же ключ. Если нативные входы меняют fingerprint, выделить новую пару и пересобрать до распространения. OTA и сборки с неизменной тройкой сохраняют пару. Для старой линии сохранить прежнюю версию ключа до конца поддержки, но [доставка OTA и директив заканчивается не позднее `notAfter`](https://docs.expo.dev/eas-update/code-signing/#key-rotation): SDK не примет заново скачанный ответ после истечения даже с подписью, сделанной заранее; локально принятый OTA может продолжать работать. Алерт за 90 дней и план выпуска/раскатки нового бинарника или снятия линии с OTA-поддержки до этой даты. Продление сертификата в Vault не меняет встроенный X.509; ротация требует новой пары и нового бинарника.

Смена `updates.url` или доверенного сертификата требует нового нативного релиза: OTA их не меняет.

## Проверки протокола

Отрицательные сценарии — только на изолированном тестовом origin с тестовыми ключами и данными.

| Проверка на каждой платформе | Что должно быть видно |
| --- | --- |
| Отклонение обновлений | Неподписанный манифест, чужой ключ, правка JSON/байтов бандла или ассета, неверная тройка, `204`, ошибка сети/ассета не меняют активный `updateId`. Проверить отсутствие смешения в кэше, имена/типы и хэши ассетов. |
| Pending B при запущенном E | Скачать B, не запускать; опубликовать rollback с временем позже B. В работающем процессе увидеть запрос с `current == embedded`, подписанную директиву и результат **fetch** `isRollBackToEmbedded: true`. Отключить сеть, выгрузить и запустить приложение: `Updates.isEmbeddedLaunch == true`, B не запустился. Повтор без нового времени не создаёт цикл reload. |
| Межконтурный replay | На тестовом origin подставить **неизменённую** подписанную директиву с более поздним `commitTime` от другой платформы, другого runtime той же платформы и другого канала, сохранив запрос целевой тройки. Каждая отклоняется по подписи и не меняет выбранный OTA; отдельно отклоняются unsigned rollback и испорченная подпись. Контроль: директива с ключом целевой тройки работает. |

Проверки ADO до включения публикации (изолированные ресурсы и тестовые credentials, значения не выводить):

- В изолированном контуре проверить обе пары app/tools веток и файлов: положительный push запускает только свою среду; PR, чужой файл, ручной запуск и пустой запрос не публикуют.
- Проверить отказ до WIF для неверного ref, запуска без Required template, ручного выбора версии и CI с tools SHA вне allowlist. Неверный caller, отозванный запрос, подмена digest, старый serial и republish из неуспешного Publish не переключают указатель.
- Prepare не получает ни sign, ни OTA write; Sign не пишет, Publish не подписывает.

**Проверка реализации:** подпись `RS256` точных байтов JSON-части и неизменность готового multipart, routing/`204`/`5xx`, выбор платформ по запросу, digest и provenance между jobs, конкурентный CAS/таймаут после записи. Не логировать сырые клиентские заголовки/идентификаторы, токены или тела подписываемых артефактов.

[example-manifest]: https://github.com/expo/custom-expo-updates-server/blob/feb29fc4ac1f5eb011bdfe95391190a91da4bb31/expo-updates-server/pages/api/manifest.ts
[example-helper]: https://github.com/expo/custom-expo-updates-server/blob/feb29fc4ac1f5eb011bdfe95391190a91da4bb31/expo-updates-server/common/helpers.ts
[ios-downloader]: https://github.com/expo/expo/blob/d5319b5f1c7b917e300b0c349f9432ea46035e8e/packages/expo-updates/ios/EXUpdates/AppLoader/FileDownloader.swift
[android-downloader]: https://github.com/expo/expo/blob/d5319b5f1c7b917e300b0c349f9432ea46035e8e/packages/expo-updates/android/src/main/java/expo/modules/updates/loader/FileDownloader.kt
[ios-selection]: https://github.com/expo/expo/blob/d5319b5f1c7b917e300b0c349f9432ea46035e8e/packages/expo-updates/ios/EXUpdates/SelectionPolicy/LoaderSelectionPolicyFilterAware.swift
[android-selection]: https://github.com/expo/expo/blob/d5319b5f1c7b917e300b0c349f9432ea46035e8e/packages/expo-updates/android/src/main/java/expo/modules/updates/selectionpolicy/LoaderSelectionPolicyFilterAware.kt
[ios-rollback]: https://github.com/expo/expo/blob/d5319b5f1c7b917e300b0c349f9432ea46035e8e/packages/expo-updates/ios/EXUpdates/AppLoader/RemoteAppLoader.swift
[android-rollback]: https://github.com/expo/expo/blob/d5319b5f1c7b917e300b0c349f9432ea46035e8e/packages/expo-updates/android/src/main/java/expo/modules/updates/loader/RemoteLoader.kt
