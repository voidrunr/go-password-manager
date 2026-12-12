# GophKeeper

GophKeeper хранит пароли, заметки, файлы, данные карт и TOTP/HOTP-коды в локальном зашифрованном хранилище и синхронизирует его через gRPC или REST. Клиент шифрует полезные нагрузки до отправки на сервер. Пароль хранилища и открытые данные секретов на сервер не попадают.

```bash
docker compose up -d
go run ./cmd/gophkeeper register -login alice
go run ./cmd/gophkeeper add -kind credential -title Mail -login alice@example.com -secret-password mail-pass
go run ./cmd/gophkeeper list
```
### TUI

```bash
go run ./cmd/gophkeeper tui
```

`Ctrl+R` переключает регистрацию и вход
`Shift Tab` `Tab` переводит фокус между полями
`Enter` отправляет форму
`Esc` отменяет ввод

### Веб-клиент

Сервер отдаёт браузерный клиент на том же адресе: `http://localhost:8080/`.

### Сервер без Compose

```bash
export GOPHKEEPER_DSN='postgres://gophkeeper:gophkeeper@localhost:5432/gophkeeper?sslmode=disable'
export GOPHKEEPER_JWT_SECRET='replace-with-at-least-32-bytes'
make build
./build/gophkeeperd
```

## Клиент

```bash
./build/gophkeeper add -kind text -title "Заметка" -text "Текст секрета"
./build/gophkeeper add -kind otp -title GitHub -otp-secret JBSWY3DPEHPK3PXP
./build/gophkeeper otp -id <secret-id>
./build/gophkeeper -transport http list
```

Глобальные флаги
    `-server`
    `-transport`
    `-dir`
    `-tls`
    `-kind`: `credential`, `text`, `binary`, `card`, `otp`

Локальное хранилище по умолчанию находится в `~/.gophkeeper`.

## Переменные окружения

Переменные окружения имеют приоритет над флагами.

| Переменная | Назначение | Значение по умолчанию |
| --- | --- | --- |
| `GOPHKEEPER_ADDR` | адрес сервера | `:8080` |
| `GOPHKEEPER_DSN` | DSN PostgreSQL | обязателен |
| `GOPHKEEPER_JWT_SECRET` | ключ подписи JWT, не короче 32 байт | обязателен |
| `GOPHKEEPER_TLS_CERT` | сертификат сервера | пусто |
| `GOPHKEEPER_TLS_KEY` | ключ сервера | пусто |
| `GOPHKEEPER_LOG_LEVEL` | `debug`, `info`, `warn` или `error` | `info` |
| `GOPHKEEPER_SERVER` | адрес сервера для клиента | `localhost:8080` |
| `GOPHKEEPER_TRANSPORT` | `grpc` или `http` | `grpc` |
| `GOPHKEEPER_CLIENT_DIR` | каталог локального хранилища | `~/.gophkeeper` |
| `GOPHKEEPER_TLS` | TLS для клиента, `1`, `t` или `true` | `false` |
| `GOPHKEEPER_TIMEOUT` | таймаут сетевых операций клиента | `30s` |

## API

- Контракт gRPC: `api/gophkeeper/v1/gophkeeper.proto`.
- OpenAPI: `api/openapi/gophkeeper.yaml`.
- Swagger UI после запуска сервера: `http://localhost:8080/swagger/index.html`.
- Raw OpenAPI: `http://localhost:8080/api/v1/openapi.yaml`.

REST-маршруты находятся под `/api/v1/auth` и `/api/v1/secrets`. gRPC использует сервисы `AuthService` и `SecretsService` на том же адресе.

## Разработка

```bash
make test
make cover
make lint
make swagger
make proto
make web
make web-test
```

```bash
export TEST_DATABASE_DSN='postgres://gophkeeper:gophkeeper@localhost:5432/gophkeeper?sslmode=disable'
make test-int
```

Без `TEST_DATABASE_DSN` тест пропускается. Команда `make proto` использует `buf` через `go run` и перегенерирует код из proto-файла.

Проверка таймаутов через Toxiproxy

```bash
make toxiproxy-up
make toxiproxy-latency
make toxiproxy-down
```
## Структура

- `cmd/gophkeeperd`: сервер
- `cmd/gophkeeper`: CLI и TUI
- `internal/crypto`: Argon2id, XChaCha20-Poly1305 и OTP
- `internal/client`: локальное хранилище, бизнес-логика клиента, transports и интерфейс
- `internal/server`: gRPC, REST и общий listener
- `internal/service`: синхронизация секретов
- `internal/repository`: PostgreSQL и in-memory реализации
- `internal/migrate`: встроенные SQL-миграции
- `internal/secretfmt`: общий формат открытого конверта и AAD для CLI TUI и веб-клиента
- `web`: Elm-клиент, WASM-мост к криптографии и встроенная раздача статики
