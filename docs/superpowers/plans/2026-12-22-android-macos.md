# Pass Android Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox syntax.

**Goal:** Перенести дизайн Pass macOS на телефон и планшет.

**Architecture:** Compose с общей темой и адаптивной областью списка и записи. Использовать текущие экранные состояния и обработчики.

**Tech Stack:** Kotlin, Compose Material 3, SwiftUI (эталон).

**Spec:** docs/superpowers/specs/2026-12-22-android-macos-design.md

## Global Constraints
Тестовые данные, без доступа к реальным интеграциям. Не менять FLAG_SECURE, синк, биометрию, хранение. Никаких новых зависимостей. Пути Kotlin относительно android/app/src/main/java/dev/mxwq/pass.

## Review Focus
839/840 dp; длинные логины; выбор после изменения ширины; блокировка; скрытие пароля при смене записи.

### 1. Эталон и тема
- [ ] Временная копия macOS: исключить Keychain, Autofill, синк и пути пользователя, открыть SwiftUI с тестовыми записями. Проверить снимки окон.
- [ ] `android/app/src/test/java/dev/mxwq/pass/PassDesignTest.kt`: проверить цвета списка, полей и кнопок обеих тем; `./gradlew testDebugUnitTest` фиксирует расхождение.
- [ ] `ui/theme/Theme.kt`: перенести Theme.swift, типографику, формы, монохромные кнопки, акцент цифр. Проверить тесты.

### 2. Список и запись
- [ ] В PassDesignTest проверить `assertFalse(isWideVault(839.dp))`, `assertTrue(isWideVault(840.dp))` до реализации.
- [ ] В `MainActivity.kt` определить `isWideVault(width: Dp): Boolean`, общий выбор, список 320 dp при ширине от 840 dp. Детали привязать к id, снять выбор при выходе и блокировке.
- [ ] `ui/screens/{VaultListScreen,EntryDetailScreen}.kt`: повторить поиск, строки и поля эталона. Проверить перенос длинного логина, смену записи, маскирование, изменение ширины и блокировку.

### 3. Остальные экраны и контроль
- [ ] Сверить `ui/screens/{UnlockScreen,OnboardingScreen,EntryEditorScreen,SettingsScreen}.kt` с эталоном, перенести поля, заголовки и действия с зонами касания от 48 dp.
- [ ] Выполнить `./gradlew testDebugUnitTest assembleDebug lintDebug`, проверить обе темы и доступность действий. Провести ревью изменений, перечислить ограничения проверки. Не коммитить чужие неотслеживаемые файлы.
