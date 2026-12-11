# 06. Контракты API

Все REST endpoint имеют префикс `/api/v1`, используют JSON. Для защищённых запросов передаётся `Authorization: Bearer <access-token>`.

## CVE-каталог

![Сценарии использования API](../diagrams/use-case.png)

| Метод и путь | Доступ | Назначение |
| --- | --- | --- |
| `GET /cves/{id}` | `USER`, `ADMIN` | Получить CVE по ID |
| `GET /cves?ids=...` | `USER`, `ADMIN` | Получить от 1 до 20 CVE по ID |
| `GET /cves` | `USER`, `ADMIN` | Поиск и страничная выдача |
| `GET /cves/sync/status` | `ADMIN` | Статус синхронизации |

Параметры списка: `page` (по умолчанию 0), `size` (100, диапазон 1–200), `query` (до 200 символов), `severity` и `sort`. Поддерживаемые сортировки: `cvss_desc`, `cvss_asc`, `date_desc`, `published_at_desc`. Поддерживаемые severity: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`, `NONE`.

Страница содержит `records`, `page`, `size`, `totalElements`, `hasNext`. CVE-ответ содержит `id`, `title`, `summary`, `severity`, `cvssScore`, `date`, `publishedAt`, `affected`, `sourceUrl`.

Поток чтения отдельной CVE: [activity.png](../diagrams/activity.png). Исходники: [use-case.mmd](../diagrams/use-case.mmd), [activity.mmd](../diagrams/activity.mmd).

## Аутентификация

| Метод и путь | Доступ | Назначение |
| --- | --- | --- |
| `POST /auth/login` | Без токена | Проверить credentials и выдать access JWT |
| `GET /auth/me` | Аутентифицированный пользователь | Вернуть имя пользователя и актуальные роли |

Login принимает `username` и `password`. Ответ содержит `accessToken`, `tokenType`, `expiresAt`, `username`, `roles`.

## Администрирование пользователей

Все `/admin/users` endpoint доступны только `ADMIN`.

| Метод и путь | Назначение |
| --- | --- |
| `GET /admin/users` | Список пользователей |
| `POST /admin/users` | Создать пользователя |
| `PUT /admin/users/{username}` | Создать или заменить пользователя |
| `PATCH /admin/users/{username}/role` | Изменить роль |
| `PATCH /admin/users/{username}/password` | Сменить пароль |
| `DELETE /admin/users/{username}` | Удалить пользователя |

Создание возвращает `201`; обновление и удаление — `204`, за исключением `PUT`, который возвращает `201` при создании и `200` при замене.

## Ошибки и доступ

Некорректные параметры возвращают `400`, отсутствие аутентификации — `401`, недостаточная роль — `403`, отсутствующая CVE — `404`, запрещённая конфликтующая операция — `409`, ошибка upstream CVE — `502`. Тело ошибки включает `code` и `message`.
