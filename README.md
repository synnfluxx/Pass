# Pass

Локальный менеджер паролей: ядро на Rust (`Argon2id` + `XChaCha20-Poly1305` + `zeroize` + UniFFI) и нативный macOS-клиент на SwiftUI/AppKit.

## Сборка

```bash
# 1. Тесты Rust-ядра
cargo test --manifest-path core/Cargo.toml

# 2. Сборка libpass_core.a и генерация Swift-биндингов
./scripts/build_rust.sh

# 3. Открыть в Xcode (бесплатный Personal Team работает из коробки)
open macos/Pass.xcodeproj
```

## Что работает на бесплатном Apple ID (Personal Team)
- Шифрованное хранилище в `~/Library/Application Support/Pass/vault.passvault`
- Touch ID / Keychain разблокировка
- 2FA (TOTP, RFC 6238) с живым таймером и копированием из окна и Menu Bar
- Menu Bar иконка + глобальный хоткей `⌘⇧P`
- Скрытый буфер обмена (`TransientType` / `ConcealedType`) с автоочисткой через 30 сек
- Автоблокировка при сне Mac и по `⌘L`

## Safari Web Extension (бесплатно локально)

`PassSafariExtension.appex` уже встроен в `Pass.app` и шарит тот же `~/Library/Application Support/Pass/vault.passvault`.

1. Открой `macos/Pass.xcodeproj` в Xcode, выбери свой **Personal Team** в *Signing & Capabilities* у таргетов `Pass` и `PassSafariExtension`, нажми `⌘R`.
2. В Safari: **Settings → Advanced → Show features for web developers**, затем **Developer → Allow unsigned extensions** (введи пароль macOS).
3. В Safari: **Settings → Extensions → включи Pass for Safari** и разреши доступ к сайтам.
4. Открой иконку **Pass** в тулбаре Safari, разблокируй vault — работают автозаполнение, 2FA и Passkeys (можно проверить на `https://webauthn.io` или `https://passkeys.io`).

## Браузерное расширение (Chrome / Arc / Brave / Edge)

1. Открой `chrome://extensions` (или `arc://extensions`), включи **Developer mode** → **Load unpacked** → выбери папку `extension/`.
2. Скопируй **ID** расширения и зарегистрируй Rust Native Messaging хост:
   ```bash
   ./scripts/install_extension_host.sh <EXTENSION_ID>
   ```
3. Перезагрузи расширение.
   - По кнопке **Fill** расширение заполняет логин + пароль на странице и копирует 2FA-код (если задан).
   - **Passkeys (WebAuthn)**: при регистрации/входе по пасскею на сайте (если vault разблокирован в расширении) появляется карточка Pass с подтверждением; если нажать *Use Browser* или vault заблокирован — срабатывает стандартный диалог браузера / Touch ID.

## TODO: при переходе на платный Apple Developer аккаунт (\$99/год)

Код расширения `PassAutoFill` уже лежит в `macos/PassAutoFill/`, но временно отвязан от сборки `Pass`, чтобы не требовать `App Groups` на бесплатном аккаунте. Чтобы включить системный AutoFill в Safari и приложениях:

1. **`macos/Pass/Pass.entitlements`**: раскомментировать `com.apple.security.application-groups` (`group.dev.mxwq.pass`).
2. **`macos/Pass/Services/VaultConfig.swift`**: вернуть `static let appGroupID: String? = "group.dev.mxwq.pass"`.
3. **`macos/Pass.xcodeproj` (в Xcode)**:
   - Выбрать платный Team в *Signing & Capabilities* у обоих таргетов (`Pass` и `PassAutoFill`).
   - В таргете `Pass` → *General* → *Frameworks, Libraries, and Embedded Content* добавить `PassAutoFill.appex` (Embed Without Signing / PlugIns).
4. После запуска включить **Pass AutoFill** в *System Settings → General → AutoFill & Passwords*.
