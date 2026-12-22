# Android system integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox syntax.

**Goal:** Вход и сохранение через штатные службы Android.

**Architecture:** Изолированные системные точки входа, общий экран подтверждения, Rust vault. Корень Kotlin: android/app/src/main/java/dev/mxwq/pass.

**Tech Stack:** Kotlin, AndroidX, Compose, UniFFI, Rust.

**Spec:** docs/superpowers/specs/2026-12-22-android-system-design.md

## Global Constraints
API 28+, inline от 30, провайдер от 34. Только синтетика. Каждая выдача с подтверждением. Не менять формат, веб-проверки и API синка. Без push и деплоя.

## Review Focus
Неизвестный домен Via, отмена биометрии, устаревшие запросы, чужой RP, обновление без потери заметок.

### Task 1: Подтверждение
- [x] Проверить запрет повторного использования и отмену в тестах.
- [x] В `security/` сделать одноразовый экран разблокировки для обеих служб, включая уже открытый сейф. В `data/VaultRepository.kt` добавить операции passkeys.

### Task 2: Autofill
- [x] Проверить неизвестный домен, выбор активной формы, одноразовые коды, сохранение остальных полей.
- [x] `autofill/PassAutofillService.kt`, `autofill/AutofillAuthActivity.kt`: нейтральная inline-подсказка, системный список, выбор после проверки, генератор, SaveInfo, подтверждение создания и обновления.

### Task 3: Credential Manager
- [x] Тесты разрешённых и неверных источников, несовпадение RP, отмена.
- [x] В `core/src/{passkey,lib}.rs` добавить отдельный Android-вход, в `credentials/` реализовать сервис и activity, проверку вызывающего приложения и запросов. Прогнать `cargo test --locked`.

### Task 4: Android
- [x] Проверить ярлыки в заблокированном состоянии и переходы по уровню API.
- [x] `MainActivity.kt`, `ui/screens/SettingsScreen.kt`, `AndroidManifest.xml`, `res/xml/`: настройки, ярлыки поиска и создания, плитка блокировки, зарегистрировать службы.
- [x] `./gradlew testDebugUnitTest assembleDebug assembleRelease lintDebug`, проверка APK и ревью. Отметить недоступные проверки на устройстве.

Android 16 AOSP, синтетический сейф: обновление 0.2.0 → 0.3.0, создание и обновление пароля, повторная авторизация мастер-паролем, Autofill с проверкой обоих значений, Credential Manager (получение пароля), плитка. Если форма закрылась до запуска подтверждения, открой Pass в течение 120 секунд, пока процесс жив.

Отдельное ревью охватило Credential Manager частично. После подтверждения начатую запись в ядре нельзя отозвать. Нет сквозной проверки отпечатка, Nothing OS, Via, Gboard, TOTP, генератора и passkeys между устройствами. Браузерный origin для Credential Manager разрешён только для подписанного Chrome release. Via использует Autofill.
