# 08. Развёртывание

## Локальная разработка

Backend можно запустить командой:

```bash
mvn -f src/backend/pom.xml spring-boot:run
```

Требуются JDK 25, Maven, обязательный `AUTH_JWT_SECRET` длиной не менее 32 байт и исходящий доступ к CVE.org и GitHub. API слушает порт `8080`. SwiftUI-клиент запускается из Xcode отдельно.

## Docker Compose

![Схема развёртывания](../diagrams/deployment.png)

Исходник: [deployment.mmd](../diagrams/deployment.mmd).

Корневой `Dockerfile` собирает backend многоэтапно на Maven/JDK 25, выполняет `mvn verify`, а затем запускает jar в JRE-образе от непривилегированного пользователя. `compose.yaml` запускает один сервис `backend`, публикует порт `8080`, передаёт `AUTH_JWT_SECRET` и монтирует именованный volume в `/app/data`.

Секрет берётся из корневого `.env` или окружения. `.env` игнорируется Git. SwiftUI frontend не включён в Compose: это нативное приложение, которое обращается к опубликованному API.

## CI

`.github/workflows/backend-ci.yml` запускается при push, pull request и вручную. Workflow использует JDK 25 и выполняет:

```bash
mvn --batch-mode --no-transfer-progress --file src/backend/pom.xml verify
```

## Операционные особенности

Потеря Docker volume означает потерю локальной H2-базы. Compose сам по себе не создаёт резервные копии. Для production дополнительно необходимы TLS, секрет-хранилище, мониторинг и политика резервного копирования.
