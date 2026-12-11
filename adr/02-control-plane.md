# 02. Backend и границы компонентов

## Технологии

- Java 25, Spring Boot 3.5.7, Maven.
- Spring MVC, Spring Security, OAuth2 Resource Server.
- JDBC через `JdbcTemplate`; H2 как реляционное хранилище.

## Архитектурные слои

![Слои backend](../diagrams/backend-architecture.png)

Исходник: [backend-architecture.mmd](../diagrams/backend-architecture.mmd).

| Пакет | Ответственность |
| --- | --- |
| `api` | REST-контроллеры, DTO, маппинг ответов, обработка ошибок |
| `application` | Сценарии каталога, синхронизации и управления пользователями |
| `domain.model` | CVE-запись, страница, состояние и статус синхронизации |
| `domain.port` | Контракты каталога и внешних источников |
| `infrastructure.persistence` | Реализация каталога на H2/JDBC |
| `infrastructure.dataset` | Загрузка и разбор CVE dataset |
| `infrastructure.cvesource` | Получение отдельных записей от CVE.org |
| `config` | Настройка Spring, HTTP-клиентов и Spring Security |

## Ключевые компоненты

- `Controller` преобразует HTTP-запросы каталога в вызовы `ApplicationService`.
- `ApplicationService` проверяет параметры и оркестрирует чтение каталога и запуск синхронизации.
- `SyncService` управляет попытками обновления CVE.
- `JdbcCatalogRepository` реализует порт каталога.
- `DatasetClient` и `OrgRecordSource` реализуют обращения к внешним источникам.
- `AdminUserController` и `AuthenticationController` предоставляют API учётных записей и входа.

Backend является модульным монолитом: компоненты запускаются и развёртываются одним приложением. Контроллеры не должны содержать бизнес-логику; инфраструктурные детали остаются за портами.
