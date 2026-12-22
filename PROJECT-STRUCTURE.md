# Структура проекта

```
sda-rust/
├── Cargo.toml               # Workspace: crates/steam-auth, crates/sda-cli, crates/sda-gui
├── Cargo.lock
├── README.md                # Описание, сборка, использование CLI и GUI
├── MANUAL-CHECKLIST.md      # Что нужно проверить вручную на живом аккаунте Steam
│
├── crates/steam-auth/       # Ядро: порт библиотеки SteamAuth + логика логина SteamKit2
│   ├── Cargo.toml
│   ├── src/
│   │   ├── lib.rs           # Публичный API crate, реэкспорт всех модулей
│   │   ├── error.rs         # Ошибки crate + nomes EResult Steam
│   │   ├── util.rs          # Ленивая десериализация uint64/int64 из JSON (число или строка)
│   │   ├── crypto.rs        # Port FileEncryptor.cs: PBKDF2-HMAC-SHA1 (50k) + AES-256-CBC
│   │   ├── time.rs          # Port TimeAligner.cs: смещение локальных часов к Steam-времени
│   │   ├── session.rs       # Port SessionData.cs: access/refresh токены, сроки действия
│   │   ├── guard.rs         # Port SteamGuardAccount.cs: код Steam Guard, хэш подтверждения
│   │   ├── confirmations.rs # Port Confirmation.cs: получение/приём/отказ от подтверждений
│   │   ├── linker.rs        # Port AuthenticatorLinker.cs: привязка аутентификатора + телефон
│   │   ├── manifest.rs      # Port Manifest.cs: maFiles, manifest.json, шифрование аккаунтов
│   │   ├── proto.rs         # Protobuf-сообщения IAuthenticationService (steammessages_auth)
│   │   ├── auth.rs          # Port LoginForm.cs (SteamKit2): login по паролю через HTTPS API
│   │   ├── web.rs           # Port SteamWeb.cs: HTTP-запросы с mobile-app user agent
│   │   └── time.rs …
│   └── tests/
│       └── live_steam.rs    # Сетевые тесты к реальному api.steampowered.com (--ignored)
│
├── crates/sda-cli/          # CLI: бинарь `sda`, весь функционал в командной строке
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs          # Точка входа, команды list/code/time/confirmations/import/login/…
│       ├── args.rs          # Парсер аргументов командной строки
│       ├── common.rs        # Вспомогательные функции: манифест, аккаунты, пароль/ключ
│       └── login.rs         # Интерактивный логин (начальный, refresh, импорт)
│
└── crates/sda-gui/          # GUI: бинарь `sda-gui`, окно на egui
    ├── Cargo.toml
    └── src/
        ├── main.rs          # Главное окно: аккаунты, код, меню, диалоги, фоновые задачи
        ├── login.rs         # Диалог логина/привязки аутентификатора (state machine)
        └── confirmations.rs # Окно подтверждений + всплывающее окно при проверке
```

## По назначению файлов

| Файл | Что делает |
|------|------------|
| `Cargo.toml` (корень) | Определяет workspace и три крейта. |
| `crates/steam-auth` | Весь игровой код: криптография, сессии, коды, подтверждения, манифест, логин Steam. |
| `crates/sda-cli` | `sda list`, `code`, `time`, `confirmations`, `import`, `login`, `deactivate`, `encrypt`, `decrypt`, `settings`. |
| `crates/sda-gui` | Окно приложения: список аккаунтов, большой код с отсчётом, меню File/Selected Account/Encryption/Help, все диалоги (логин, импорт, настройки, шифрование, деактивация, welcome, unlock), окно и всплывашка подтверждений. |
| `README.md` | Инструкция по сборке и использованию, таблица соответствия C# → Rust, ограничения. |
| `MANUAL-CHECKLIST.md` | Чек-лист того, что нужно проверить вручную на живом аккаунте (привязка, телефон, confirmations, совместимость файлов с C#). |

## Библиотеки (Crates.io)

Критические зависимостиworkspace: `serde`, `serde_json`, `thiserror`, `reqwest`, `base64`, `url`, `aes`, `cbc`, `sha1`, `hmac`, `pbkdf2`, `rsa`, `hex`, `uuid`, `rand`, `prost` (в `steam-auth`); `eframe`+`egui`+`rfd`+`rpassword` (в `sda-gui`/`sda-cli`).
