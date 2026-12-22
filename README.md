# sda-rust — Steam Desktop Authenticator, порт на Rust

Полный порт [SteamDesktopAuthenticator](https://github.com/Jessecar96/SteamDesktopAuthenticator)
(C# / WinForms, ~4.7k строк) на Rust. Логика повторена по исходникам: включая
библиотеку `SteamAuth` из сабмодуля `lib/SteamAuth`, которая в архиве была
пустой — её исходники взяты из апстрима `geel9/SteamAuth`.

## Состав

| Крейт | Что внутри |
|---|---|
| `crates/steam-auth` | Ядро: `FileEncryptor`, `SteamGuardAccount`, `TimeAligner`, `SessionData`, `AuthenticatorLinker`, `Confirmation`, `SteamWeb`, `Manifest`, плюс замена SteamKit2 для логина |
| `crates/sda-cli` | Бинарь `sda` — весь функционал в командной строке |
| `crates/sda-gui` | Бинарь `sda-gui` — окно на egui (главное окно, диалоги, confirmations) |

Соответствие исходникам:

| C# | Rust |
|---|---|
| `FileEncryptor.cs` | `crates/steam-auth/src/crypto.rs` |
| `SteamGuardAccount.cs` | `guard.rs`, `confirmations.rs` |
| `TimeAligner.cs` | `time.rs` |
| `SessionData.cs` | `session.rs` |
| `AuthenticatorLinker.cs` | `linker.rs` |
| `Confirmation.cs` | `confirmations.rs` |
| `SteamWeb.cs` | `web.rs` |
| `Manifest.cs` | `manifest.rs` |
| `LoginForm.cs` (SteamKit2) | `auth.rs` + `proto.rs` |
| `MainForm.cs`, `SettingsForm.cs`, `WelcomeForm.cs`, `ConfirmationFormWeb.cs`, `TradePopupForm.cs`, `ImportAccountForm.cs`, `InputForm.cs`, `ListInputForm.cs`, `PhoneInputForm.cs`, `CaptchaForm.cs` | `crates/sda-gui/src/*`, `crates/sda-cli/src/*` |

## Сборка

Нужен Rust (MSVC-тулчейн) и Visual Studio Build Tools с Windows SDK.

```
cargo build --release
```

Бинари: `target/release/sda.exe`, `target/release/sda-gui.exe`.

`maFiles` по умолчанию лежит рядом с exe (`<exe>/maFiles`), как в C#-версии.
Переопределяется переменной `SDA_MAFILES_DIR` или флагом `--ma-dir`.

## Формат файлов — совместим с C#

* `maFiles/manifest.json` — те же ключи: `encrypted`, `first_run`, `entries`
  (`encryption_iv`, `encryption_salt`, `filename`, `steamid`), `periodic_checking`,
  `periodic_checking_interval`, `periodic_checking_checkall`,
  `auto_confirm_market_transactions`, `auto_confirm_trades`.
* `maFiles/<steamid>.maFile` — те же поля: `shared_secret`, `serial_number`,
  `revocation_code`, `uri`, `server_time`, `account_name`, `token_gid`,
  `identity_secret`, `secret_1`, `status`, `device_id`, `phone_number_hint`,
  `confirm_type`, `fully_enrolled`, `Session { SteamID, AccessToken, RefreshToken, SessionID }`.
* Шифрование: PBKDF2-HMAC-SHA1, 50 000 итераций, соль 8 байт, AES-256-CBC с
  PKCS#7, IV 16 байт; соль и IV в base64 в manifest, шифротекст в maFile
  в base64. Вектор из эталонной реализации закреплён тестом.

Обратная совместимость: файлы, созданные C#-версией, читаются как есть, и
наоборот — в том числе зашифрованные.

## CLI

```
sda list                      # список счетов + текущий код
sda code -a alice             # код одного счёта; --watch для отсчёта
sda time                      # локальное время / время Steam / смещение
sda confirmations -a alice    # pending confirmations; --accept-all / --deny-all / --accept ID / --deny ID
sda import 123.maFile         # импорт (--import-key для зашифрованного источника, --no-login)
sda login                     # логин + привязка SDA как аутентификатора
sda login --refresh -a alice  # перелогин для обновления сессии
sda deactivate -a alice --scheme 1|2
sda encrypt --new-key <PASSKEY> [-k <current>]
sda decrypt -k <PASSKEY>
sda settings [--periodic on|off] [--interval N] [--check-all on|off]
             [--auto-trades on|off] [--auto-market on|off]
```

Флаги `-k/--key`, `--ma-dir`, `-a/--account`, `--json` — глобальные. Пример:

```
sda -k 'my passkey' list --json
```

## GUI

`sda-gui` поддерживает `-k <passkey>` (как `CommandLineOptions` в C#).
`-s/--silent` (старт в трей) не реализован — трей в egui не входит в этот порт.

## Что сделано иначе

1. **Логин.** В C# это SteamKit2 (`CredentialsAuthSession`) поверх WebSocket CM.
   Здесь те же сервисы вызываются по HTTPS: `IAuthenticationService`
   (`GetPasswordRSAPublicKey`, `BeginAuthSessionViaCredentials`,
   `UpdateAuthSessionWithSteamGuardCode`, `PollAuthSessionStatus`) — запросы
   protobuf в `input_protobuf_encoded`, ответы читаются по `X-eresult`.
   Протобаф-сообщения объявлены вручную в `proto.rs` (по
   `steammessages_auth.steamclient.proto` из SteamDatabase/Protobufs).
   AES/RSA/HMAC/TOTP — через `rsa`, `aes`, `cbc`, `hmac`, `sha1`, `pbkdf2`.
2. **Трей и всплывающие окна ОС** заменены окном в приложении
   (`TradePopupForm` → плавающее окно с подтверждениями и авто-принятием).
3. **Steam-код из текущей сессии.** Периодическая проверка и авто-подтверждение
   работают по тем же настройкам manifest, что и в C#.

## Проверка

```
cargo test --workspace                              # 24 юнит-теста
cargo test -p steam-auth --test live_steam -- --ignored   # сетевые тесты к Steam
```

Юнит-тесты закрепляют совместимость: вектор шифрования из C#-алгоритма, Steam
Guard-коды (`steam-totp`), confirmation-хэши (`confirmationKey`),
round-trip манифеста и шифрования, парсинг maFile/manifest по именам полей C#.

Живые тесты (реальная сеть, без аккаунта) проверяют: синхронизацию времени,
получение RSA-ключа, шифрование пароля под 2048-битный модуль,
`BeginAuthSessionViaCredentials` с заведомо неверным паролем → `EResult 5`
(`InvalidPassword`), и то, что для несуществующего аккаунта сессия не
создаётся.

## Ограничения

* `lib/SteamAuth` в исходном архиве отсутствовал; аудит «один в один» по C#
  возможен только при наличии этого сабмодуля. Логика восстановлена по
  апстриму библиотеки. Исходный C#-каталог после порта удалён — сверка
  вручную описана в `MANUAL-CHECKLIST.md`.
* `CaptchaForm` (C#) в апстриме не используется — в GUI не переносился.
* Промпты (пароль, passkey, коды) требуют TTY: при запуске без терминала CLI
  возвращает ошибку вместо зависания на `read`.
* Проверено на Windows 11 с MSVC; на Linux/macOS код переносим (кроме
  путей/иконки), но не собирался.
