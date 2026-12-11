# Архитектура

## Контекст

Система состоит из нативного SwiftUI frontend, одного Spring Boot backend и H2. Backend обращается к CVE.org для точечного запроса записи и к CVEProject/cvelistV5 для синхронизации.

![Контекстная диаграмма](../diagrams/context.png)

Исходник: [context.mmd](../diagrams/context.mmd).

## Backend

Backend — модульный монолит, собранный по слоям:

| Слой | Пакет | Назначение |
| --- | --- | --- |
| API | `api` | REST-контроллеры, DTO, mapping и HTTP-ошибки |
| Application | `application` | Сценарии каталога, sync и управления аккаунтами |
| Domain | `domain.model`, `domain.port` | Модели и интерфейсы портов |
| Infrastructure | `infrastructure.*` | JDBC-репозиторий и клиенты CVE |
| Configuration | `config` | Spring wiring, HTTP-клиенты и Security |

![Слои backend](../diagrams/backend-architecture.png)

Поток запроса каталога: контроллер → `ApplicationService` → порт `CatalogRepository` → `JdbcCatalogRepository` → H2. Контроллеры не содержат бизнес-логики.

## Frontend

SwiftUI UI зависит от `AuthViewModel` и `CVEListViewModel`. `CVEListViewModel` вызывает протокол `CVERepository`; сетевую реализацию предоставляет `CVEAPIClient`. DTO преобразуются в клиентские модели. `AuthViewModel` управляет входом и Keychain-сессией.

Frontend задаёт адрес API через Xcode build setting `CVE_API_BASE_URL`, который передаётся в Info.plist как `CVEAPIBaseURL`.

## JWT и авторизация

Login проверяется Spring Security через JDBC-пользователей и BCrypt. Backend выдаёт access JWT HS256. Защищённые запросы передают Bearer token; backend повторно загружает пользователя и его текущие роли из H2, а также сверяет `credential_version`.

На frontend сохраняется access token в Keychain с `WhenUnlockedThisDeviceOnly`. Refresh token нет; при истечении или отзыве требуется повторный вход.

## H2 и CVE-поток

H2 содержит `cve_records`, `cve_sync_state`, `users`, `authorities`. Схема создаётся из `src/backend/src/main/resources/schema.sql`, доступ реализован через `JdbcTemplate`.

При `GET /api/v1/cves/{id}` backend сначала ищет запись в H2. Если она отсутствует, запрашивает CVE.org, преобразует ответ и сохраняет его. Синхронизация каталога по delta log запускается фоново при запросах к операциям каталога, если наступил заданный интервал; изменения сохраняются транзакционно.

![Схема данных](../diagrams/data-model.png)

![Поток синхронизации](../diagrams/sequence-cve-sync.png)

Другие диаграммы и исходники находятся в [diagrams/](../diagrams/).

## Границы развёртывания

Docker Compose содержит один сервис backend и именованный volume для файла H2. SwiftUI frontend запускается отдельно на платформе Apple. Проект не является набором независимо развёртываемых backend-микросервисов.
