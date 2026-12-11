# Архитектура App sec

Документы описывают текущее устройство проекта: нативный SwiftUI-клиент, единый Spring Boot backend и внешние источники CVE. Это архитектурный обзор существующей реализации, а не утверждение, что проект уже состоит из микросервисов.

| Документ | Содержание |
| --- | --- |
| [01-system-context.md](01-system-context.md) | Контекст системы и внешние участники |
| [02-control-plane.md](02-control-plane.md) | Backend, его слои и границы компонентов |
| [03-data-sync.md](03-data-sync.md) | Поток синхронизации CVE |
| [04-mobile-frontend.md](04-mobile-frontend.md) | Архитектура SwiftUI-клиента |
| [05-data-model.md](05-data-model.md) | Модель данных и H2 |
| [06-api-contracts.md](06-api-contracts.md) | HTTP API |
| [07-security.md](07-security.md) | Аутентификация и разграничение доступа |
| [08-deployment.md](08-deployment.md) | Локальный запуск, Docker Compose и CI |
| [09-crosscutting.md](09-crosscutting.md) | Сквозные требования и тестирование |
| [10-decisions-and-risks.md](10-decisions-and-risks.md) | Архитектурные решения и риски |

Исходники Mermaid и PNG-рендеры находятся в [diagrams/](../diagrams/). Пересобрать изображения можно из корня проекта командой `python3 diagrams/render.py`.

GitHub автоматически показывает имя, сообщение последнего коммита и дату в списке файлов папки после публикации изменений.
