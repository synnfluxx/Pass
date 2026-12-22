# Pass Android

Jetpack Compose Android client (`minSdk 28`, `targetSdk 37`) backed by the shared Rust `pass_core` via `cargo-ndk` (`arm64-v8a`) and UniFFI Kotlin bindings.

## Build (single Gradle command)

Building the APK automatically compiles `../core` for `arm64-v8a` via `cargo-ndk`, places `libpass_core.so` in `app/src/main/jniLibs/arm64-v8a/`, and generates UniFFI Kotlin bindings into `app/build/generated/source/uniffi/`:

```bash
./gradlew assembleDebug
```

Run JVM unit tests (`SyncClientTest`):

```bash
./gradlew testDebugUnitTest
```

## Security design

- Vault stored strictly at `noBackupFilesDir/pass/vault.passvault` (0700 directory created by Rust core; `filesDir` is never used directly).
- `android:allowBackup="false"`, full cloud/device-transfer extraction rules excluded.
- `network_security_config.xml` disables cleartext HTTP (`cleartextTrafficPermitted="false"`).
- `FLAG_SECURE` enabled on all activities.
- Biometric unlock wraps the raw 32-byte vault key with an Android Keystore AES-256-GCM key (`setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`).
- Sync Bearer token is stored encrypted via an Android Keystore AES-256-GCM key.
- AutofillService verifies `webDomain` and explicit `androidapp://<package>` bindings; unknown apps never receive credentials without explicit user selection.
