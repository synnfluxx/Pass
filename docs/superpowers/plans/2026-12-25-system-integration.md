# System Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Pass work through free native integrations on Safari and Android while leaving Chrome/Firefox extension work deferred.

**Architecture:** Keep the existing Rust vault and platform-native provider boundaries. Android uses Credential Manager on API 34+ and legacy Autofill on supported older devices; macOS embeds the Safari Web Extension in Pass.app. Keep the paid Authentication Services credential-provider target separate.

**Tech Stack:** Rust, Kotlin, Android Credential Manager/Autofill, Swift, AuthenticationServices, Xcode project settings, Gradle.

**Spec:** `docs/superpowers/specs/2026-12-25-system-integration-design.md`

## Global Constraints

- Preserve the current uncommitted user changes.
- Keep Android arm64 support and the existing minimum SDK.
- Use the platform APIs already present in the project.
- A physical Android device is unavailable in this workspace.
- Chrome or Firefox extension autofill is outside this change.

## Review Focus

- Empty/unsupported Credential Manager requests must return a handled result or cancellation, never silently hang.
- Password save/update must reject stale or mismatched requests before modifying the vault.
- Passkey requests must preserve caller identity, RP binding, user verification, and response handoff.
- Android Autofill tickets must survive activity recreation and cancellation without leaking request state.
- The free macOS app embeds Safari Web Extension only. Native macOS AutoFill requires paid provisioning and remains deferred.

---

### Task 1: Establish native build failures and provider target state

**Files:**
- Modify: only files required by the failing build/configuration.
- Test: existing Android and Xcode build targets.

**Interfaces:**
- Produces a concrete list of failing target/configuration checks for Tasks 2–4.

- [ ] **Step 1: Run native builds**

Run:
```bash
(cd android && ./gradlew testDebugUnitTest assembleDebug assembleRelease --no-daemon)
xcodebuild -project macos/Pass.xcodeproj -scheme Pass -configuration Debug -sdk macosx build CODE_SIGNING_ALLOWED=NO
```

Record target, manifest, signing, or compiler failures without changing code.

- [ ] **Step 2: Inspect generated products**

Verify the app contains `Contents/PlugIns/PassAutoFill.appex` and that the
extension has `NSExtensionPointIdentifier` set to
`com.apple.authentication-services-credential-provider-ui`.

- [ ] **Step 3: Add or update focused regression tests for each reproducible failure**

Use the existing Kotlin/Rust test styles. Keep tests at the policy or parser
boundary when the platform cannot be exercised without a device.

### Task 2: Complete Android Credential Manager request handling

**Files:**
- Modify: `android/app/src/main/java/dev/mxwq/pass/credentials/PassCredentialProviderService.kt`
- Modify: `android/app/src/main/java/dev/mxwq/pass/credentials/CredentialActivity.kt`
- Modify: `android/app/src/main/java/dev/mxwq/pass/credentials/PasskeyRequest.kt`
- Modify: `android/app/src/main/java/dev/mxwq/pass/credentials/Caller.kt`
- Test: `android/app/src/test/java/dev/mxwq/pass/credentials/CredentialPolicyTest.kt`
- Test: add focused parser/policy tests beside existing credential tests if needed.

**Interfaces:**
- `PassCredentialProviderService` continues to expose password and public-key
  capabilities from `credential_provider.xml`.
- `CredentialActivity.Request` remains the single final-phase request parser
  and must reject unsupported, stale, malformed, or caller-mismatched intents.

- [ ] **Step 1: Write failing tests**

Cover unsupported option mixtures, missing final options, stale pending intents,
malformed RP JSON, invalid caller signatures, and empty choice sets. Assert that
the request is rejected without vault mutation.

- [ ] **Step 2: Run the focused Android tests and verify failure**

Run:
```bash
(cd android && ./gradlew testDebugUnitTest --tests '*CredentialPolicyTest' --no-daemon)
```

- [ ] **Step 3: Implement the smallest request-handling fixes**

Preserve the existing approval gate and vault identity checks. Ensure every
supported final request has exactly the data it needs, unsupported requests
finish with a provider response/cancellation path, and PendingIntents use
request-unique identity so concurrent system prompts cannot collide.

- [ ] **Step 4: Run focused tests, then all Android unit tests**

Run:
```bash
(cd android && ./gradlew testDebugUnitTest --no-daemon)
```

- [ ] **Step 5: Commit the Android Credential Manager fix**

```bash
git add android docs/superpowers
git commit -m "fix: complete Android credential provider handoff"
```

### Task 3: Complete Android legacy Autofill integration

**Files:**
- Modify: `android/app/src/main/java/dev/mxwq/pass/autofill/PassAutofillService.kt`
- Modify: `android/app/src/main/java/dev/mxwq/pass/autofill/AutofillAuthActivity.kt`
- Modify: `android/app/src/main/java/dev/mxwq/pass/autofill/AutofillStructure.kt`
- Modify: `android/app/src/main/java/dev/mxwq/pass/MainActivity.kt`
- Modify: Android settings/onboarding UI only if needed to expose system setup.
- Test: `android/app/src/test/java/dev/mxwq/pass/autofill/AutofillPolicyTest.kt`
- Test: add focused request-ticket tests if needed.

**Interfaces:**
- `PassAutofillService` keeps `onFillRequest` and `onSaveRequest` as the
  system entry points.
- `AutofillAuthActivity` consumes `Operation` tickets and returns an
  `EXTRA_AUTHENTICATION_RESULT` dataset.

- [ ] **Step 1: Write failing tests**

Cover username/password/new-password/confirmation classification, same-form
validation, save/update selection, ticket expiration/cancellation, and
unsupported structures.

- [ ] **Step 2: Run the focused tests and verify failure**

Run:
```bash
(cd android && ./gradlew testDebugUnitTest --tests '*AutofillPolicyTest' --no-daemon)
```

- [ ] **Step 3: Fix only the failing lifecycle and parsing paths**

Keep secrets out of fill responses until the authenticated activity returns.
Make request tickets single-use, cancellation-safe, and independent across
concurrent forms. Ensure the service metadata and settings activity match the
registered service.

- [ ] **Step 4: Build debug and release APKs**

Run:
```bash
(cd android && ./gradlew testDebugUnitTest assembleDebug assembleRelease --no-daemon)
```

### Task 4: Keep free macOS Safari integration shippable

**Files:**
- Modify: `macos/Pass.xcodeproj/project.pbxproj` to keep `PassAutoFill`
  outside the free app product.
- Modify: `README.md` with the exact enablement steps after build verification.
- Test: Xcode build and product inspection.

**Interfaces:**
- `PassSafariExtension` remains the free macOS integration entry point.

- [ ] **Step 1: Write a focused source/build regression check**

Assert the free app embeds `PassSafariExtension.appex` and does not embed
`PassAutoFill.appex`.

- [ ] **Step 2: Run the check against the current project and verify failure or
  missing runtime wiring**

- [ ] **Step 3: Fix target wiring and provider lifecycle**

Ensure the Safari extension remains embedded, domain matching remains
restrictive, and Touch ID failure falls back to the master-password path.

- [ ] **Step 4: Build all macOS targets and inspect the app**

Run:
```bash
xcodebuild -project macos/Pass.xcodeproj -scheme Pass -configuration Debug -sdk macosx build CODE_SIGNING_ALLOWED=NO
find "$HOME/Library/Developer/Xcode/DerivedData" -path '*/Build/Products/Debug/Pass.app/Contents/PlugIns/PassSafariExtension.appex' -type d -print -quit | grep .
! find "$HOME/Library/Developer/Xcode/DerivedData" -path '*/Build/Products/Debug/Pass.app/Contents/PlugIns/PassAutoFill.appex' -type d -print -quit | grep .
```

### Task 5: Full verification and documentation

**Files:**
- Modify: `README.md` only for verified native setup instructions.
- Modify: provider files only for failures found during full verification.

- [ ] **Step 1: Run Rust tests and extension syntax/manifest checks**

```bash
(cd core && cargo test --locked)
node --check extension/background.js
node --check extension/passkey-inject.js
node --check extension/passkey-bridge.js
```

- [ ] **Step 2: Run Android and macOS verification commands from Tasks 3–4**

- [ ] **Step 3: Review the final diff for unrelated changes**

Do not revert pre-existing user edits. Report any remaining device-only
verification limitation explicitly.
