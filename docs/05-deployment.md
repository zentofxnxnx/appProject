# Сборка, выпуск и развёртывание

## Требования к среде

| Компонент | Требование |
| --- | --- |
| Backend | JDK 25, Maven 3.9.11 |
| Frontend | macOS и Xcode 27.0 |
| Smoke-check | Python 3.9+ |
| Контейнеры backend | Docker Engine/Desktop и Docker Compose |
| CVE sync | Исходящий доступ к CVE.org и GitHub |

## Сборка и тестирование backend

Из корня репозитория:

```bash
mvn --batch-mode --no-transfer-progress --file src/backend/pom.xml verify
```

Результат Spring Boot packaging — jar в `src/backend/target/`. Maven скачивает зависимости из `pom.xml`; отдельный сервер H2 для тестов не нужен.

## Запуск backend локально

Для Spring Security нужен `AUTH_JWT_SECRET` длиной минимум 32 байта. Секрет задаётся через окружение или локальный `.env`, не коммитится и не включается в образ.

```bash
export AUTH_JWT_SECRET="$(openssl rand -hex 32)"
mvn -f src/backend/pom.xml spring-boot:run
```

API доступен на `http://127.0.0.1:8080`. По умолчанию H2 использует файл `./data/cve-db` относительно каталога backend. Не запускайте несколько экземпляров локального приложения поверх одного H2-файла одновременно.

## Запуск backend через Docker Compose

Для постоянного секрета добавьте в корневой `.env` значение:

```dotenv
AUTH_JWT_SECRET=<случайная строка не короче 32 байт>
```

Сгенерировать случайное hex-значение:

```bash
openssl rand -hex 32
```

Затем из корня проекта:

```bash
docker compose up --build
```

Compose запускает один сервис `backend` на порту `8080`, а H2 сохраняет в volume `backend-data`. Остановить контейнеры можно `docker compose down`; volume остаётся. Удаление volume уничтожит локальную базу. `.env` игнорируется Git.

![Схема развёртывания](../diagrams/deployment.png)

## Запуск SwiftUI frontend

Frontend не запускается в Docker. Откройте `src/frontend/Untitled Project.xcodeproj`, выберите схему `MyApp` и target **My Mac** или симулятор iOS. `CVE_API_BASE_URL` должен указывать на backend, например:

```text
http://127.0.0.1:8080/api/v1/cves
```

Для физического устройства задайте адрес backend, доступный устройству в локальной сети. Не используйте `127.0.0.1` как адрес Mac с iPhone: это loopback самого iPhone.

## Выпуск и CI

GitHub Actions workflow `.github/workflows/backend-ci.yml` запускается на push и pull request, а также вручную. Он выполняет `mvn verify` на JDK 25. Dockerfile собирает проект многоэтапно и также выполняет `verify`; runtime использует JRE 25 и непривилегированного пользователя.

Перед выпуском:

1. Запустить CI и убедиться, что тесты проходят.
2. Проверить, что секреты и локальные `.env` не добавлены в Git.
3. Проверить Docker build и запуск backend с корректным `AUTH_JWT_SECRET`.
4. Проверить сохранность/резервное копирование H2 volume.
5. Для production обеспечить TLS, безопасное хранилище секрета, мониторинг и резервное копирование; текущая конфигурация предназначена прежде всего для локальной разработки.
