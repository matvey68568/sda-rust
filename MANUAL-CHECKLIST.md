# Что осталось сделать вручную (проверка на живом аккаунте)

Всё, что можно было проверить без реальных Steam-аккаунтов, проверено
автоматически (см. корневой README, раздел «Проверка»). Осталось то, что
требует твоих личных учёток — исходники C# я уже удалил, поэтому ниже
зафиксированы все решения по логике, чтобы было с чем сверяться.

## 1. Привязка аутентификатора (`sda login` / кнопка «Login / Add Account»)

Ожидаемый сценарий совпадает с `LoginForm.cs`:

1. Логин по паролю → `BeginAuthSessionViaCredentials` (mobile app platform).
2. Steam просит код (email / device) либо подтверждение в приложении;
   при наличии существующего maFile с `shared_secret` device-код
   подставляется автоматически.
3. Получаем `access_token` + `refresh_token`, сохраняем в сессию.
4. `AddAuthenticator` → `LinkResult`:
   - `AwaitingFinalization` — ок;
   - `MustProvidePhoneNumber` (`status == 2`) — пошаговая привязка номера:
     `SetAccountPhoneNumber` → подтверждение email (`IsAccountWaitingForEmailConfirmation`) →
     `SendPhoneVerificationCode` → `VerifyAccountPhoneWithCode`;
   - `AuthenticatorPresent` (`status == 29`), `GeneralFailure`.
5. Номер пишется в `device_id` (`android:<uuid4>`), манифест сохраняет
   maFile сразу после шага 4 (passkey спрашивается как в C#: для пустого
   манифеста — новый; для зашифрованного — текущий).
6. Показ `revocation_code`, повторный ввод кода → `FinalizeAddAuthenticator`
   (цикл до `want_more == false`, лимит 10 повторов, статус 89 = неверный SMS,
   88 = не удалось сгенерировать корректные коды).

Если какой-то шаг требуют не так, как у Steam сейчас — правки строго в
`crates/steam-auth/src/linker.rs`.

Коды: `steam-auth/src/guard.rs::generate_code` / `generate_confirmation_hash`
(эталонные векторы `steam-totp` уже совпадают; проверено повторно на release).

## 2. Trade confirmations

- `fetch_confirmations` → `GET /mobileconf/getlist`, параметры
  `p` (device_id), `a` (steamid), `t`, `k` (HMAC идентити-секрета по `conf`),
  `m=react`, `tag=conf`, cookie `steamLoginSecure` / `sessionid` /
  `mobileClient=android`.
- accept/deny — `ajaxop` с `tag=accept|reject`, `cid`, `ck`; массовые —
  `multiajaxop`.
- авто-подтверждение в GUI/CLI действует по `auto_confirm_trades` и
  `auto_confirm_market_transactions` из manifest.

Проверено только на сетевом уровне с фиктивным maFile: Steam вернул
`{"success":false}` — код распознан и показан как ошибка (не как «пустой
список»). На живом аккаунте ожидаем реальный список.

## 3. Перелогин сессии / истечение токенов

- `SessionData::refresh_access_token(false)` → `GenerateAccessTokenForApp`.
- Порог: access token истёк или не парсится → обновляем; refresh токен истёк
  → «Login Again» (как сообщение в `ConfirmationFormWeb.cs`).
- В GUI обновлённая сессия сразу пишется обратно в maFile
  (`persist_account` → `save_account` с текущим passkey).

## 4. Совместимость файлов с C#-версией

Сделать один раз на копии: открыть манифест C#-версией, потом `sda list -k <key>`
и наоборот — `sda encrypt --new-key <key>` → открыть в C#-версии. Вектор
AES/PBKDF2 из C#-алгоритма закреплён тестом, формат полей — тоже, но
живой перенос туда-сюда я не делал.

## 5. Что сознательно не портировано

- `-s/--silent` (старт в трей) и иконка в системном трее.
- `CaptchaForm` — в апстриме не вызывается.
- Автостарт «no accounts → WelcomeForm» есть в GUI (окно Welcome с
  «Just Start» и «Import Config…»); в CLI эквивалент — `import` и `settings`.
