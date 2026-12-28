# System integration design

## Intent

Pass must be usable as a system password and passkey provider on macOS and
Android. Browser extension work for Chrome and Firefox is deferred.

## Goals

- macOS: ship the Safari Web Extension in `Pass.app`, with password lookup,
  unlock, Touch ID, 2FA, and passkey support.
- Android: make the Credential Manager provider and legacy Autofill service
  discoverable, selectable, and functional for password save/fill and passkey
  create/sign flows.
- Keep secrets inside the existing vault and require the existing approval
  gate before returning credentials.
- Add tests for request parsing, provider configuration, and failure paths.

## Non-goals

- Chrome or Firefox extension autofill and save flows.
- Browser WebAuthn interception through JavaScript.
- Replacing the existing vault, sync protocol, or cryptography.

## Constraints

- Preserve the current uncommitted user changes.
- Keep Android arm64 support and the existing minimum SDK.
- Use the platform APIs already present in the project.
- A physical Android device is unavailable in this workspace, so device
  verification must be represented by build/unit checks and clear setup
  instructions.

## Approaches

1. Make the native macOS and Android providers complete. This is the selected
   approach because it matches the requested system integration and avoids
   browser-specific behavior.
2. Make the extension the primary browser integration. Deferred to a later
   Chrome/Firefox-specific project.
3. Keep manual fill and add documentation only. Rejected because it leaves
   system password saving and passkey selection broken.

## Design

### macOS

The free product embeds only the Safari Web Extension. The paid
`PassAutoFill` target remains available for a future signed distribution, but
is not embedded because Apple's macOS AutoFill credential-provider capability
requires paid provisioning.

### Android

Keep Credential Manager on API 34+ and legacy Autofill for older devices.
Validate the provider manifest metadata, pending-intent request handoff,
calling-app identity checks, password save/update, passkey create/sign, and
settings discovery. Add explicit handling for unsupported or empty requests
so the system receives a valid cancellation/error instead of a silent finish.

## Verification

- Rust unit and end-to-end tests.
- Android unit tests and debug/release builds.
- macOS `xcodebuild` checks for the app, Safari extension, and AutoFill
  extension.
- JavaScript syntax/manifest validation only; no browser extension behavior
  is expanded in this change.
