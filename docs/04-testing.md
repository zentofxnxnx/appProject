# Тестирование

## Backend tests

Backend-тесты написаны на JUnit 5, Spring Boot Test, AssertJ и Mockito. Интеграционные тесты используют in-memory H2; внешние интеграции подменяются тестовыми doubles/моками.

| Группа | Проверяемое поведение | Примеры |
| --- | --- | --- |
| API и безопасность | Login, JWT, доступ USER/ADMIN, административные операции, отзыв доступа | `RbacIntegrationTest` |
| Контекст приложения | Внедрение компонентов и запуск command context | `ArchitectureWiringTest`, `UserCommandContextTest` |
| Application | Нормализация фильтров и правила выборки каталога | `ApplicationServiceTest` |
| CVE parsing | Разбор CVE.org / dataset форматов | `RecordParserTest` |
| Dataset client | Delta log, временные окна, дедупликация, проверка source URL | `DatasetClientTest` |
| JDBC repository | Страницы, сортировка, sync lock, запись и удаление CVE | `JdbcCatalogRepositoryTest` |

Последний выполненный `mvn verify` запускал 30 тестов без ошибок. Docker build также выполняет `mvn verify`.

## Запуск тестов

Из корня репозитория:

```bash
mvn --batch-mode --no-transfer-progress --file src/backend/pom.xml verify
```

Для локального запуска можно использовать:

```bash
mvn -f src/backend/pom.xml test
```

## CI

Workflow `.github/workflows/backend-ci.yml` запускается на `push`, `pull_request` и вручную через `workflow_dispatch`. Он устанавливает JDK 25 и выполняет Maven `verify`. CI не требует JWT-секрета, внешней H2 или доступа к CVE источникам: в интеграционных тестах используются in-memory базы и заглушки.

## Smoke-check

`scripts/smoke-check.py` — отдельная проверка работающего backend, не unit-тест. Она обращается к API, проверяет известную CVE `CVE-2021-44228`, её наличие в списке и доступность sync status. Для запуска нужен поднятый backend и сетевой доступ к источникам данных:

```bash
python3 scripts/smoke-check.py
```

## Frontend

В текущей структуре frontend нет отдельного автоматизированного набора тестов Swift. Проверка UI выполняется запуском схемы `MyApp` из Xcode на **My Mac** или симуляторе; при изменении frontend требуется вручную проверить вход, восстановление Keychain-сессии, каталог и обработку ошибок API.

## Критерии готовности изменения

- Backend-компиляция и тесты проходят через `mvn verify`.
- Изменения API/security покрыты интеграционными тестами.
- Изменения схемы/SQL покрыты тестами с H2.
- Для изменений синхронизации проверены успешный ответ источника, отсутствие изменений и ошибки источника.
- Изменения клиентского поведения проверены в Xcode на целевой платформе.
