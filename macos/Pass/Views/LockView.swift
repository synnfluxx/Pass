import AppKit
import SwiftUI

struct LockView: View {
    @Bindable var store: VaultStore
    @Environment(\.colorScheme) private var colorScheme
    @State private var password = ""
    @State private var confirmPassword = ""
    @State private var enableTouchID = true
    @State private var seedSamples = false
    @FocusState private var isPasswordFocused: Bool

    var body: some View {
        ZStack {
            Theme.bgDetail.ignoresSafeArea()

            VStack(spacing: 28) {
                VStack(spacing: 12) {
                    RoundedRectangle(cornerRadius: 12)
                        .fill(Theme.badgeFill)
                        .frame(width: 48, height: 48)
                        .overlay {
                            Image(systemName: "lock.fill")
                                .font(.system(size: 20, weight: .semibold))
                                .foregroundStyle(Theme.badgeText)
                        }

                    Text(store.hasExistingVault ? "Pass Vault" : "Create Vault")
                        .font(.system(size: 24, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)

                    Text(
                        store.hasExistingVault
                            ? "Enter your master password or use Touch ID"
                            : "Encrypted locally with Argon2id + XChaCha20-Poly1305"
                    )
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.textSecondary)
                }

                VStack(spacing: 14) {
                    SecureField("Master password", text: $password)
                        .textFieldStyle(.plain)
                        .font(.system(size: 14, design: .monospaced))
                        .foregroundStyle(Theme.textPrimary)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 11)
                        .background(Theme.bgInput)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Theme.borderInput, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .focused($isPasswordFocused)
                        .onSubmit { submit() }

                    if !store.hasExistingVault {
                        let pwStrength = evaluatePasswordStrength(password: password)
                        if !password.isEmpty {
                            HStack(spacing: 10) {
                                GeometryReader { geo in
                                    ZStack(alignment: .leading) {
                                        Rectangle().fill(Theme.progressTrack).frame(height: 2)
                                        Rectangle()
                                            .fill(Theme.securityColor(for: pwStrength.score))
                                            .frame(width: geo.size.width * (CGFloat(pwStrength.score) / 100.0), height: 2)
                                    }
                                    .frame(maxHeight: .infinity, alignment: .center)
                                }
                                .frame(height: 10)
                                Text("\(pwStrength.score)% \(pwStrength.label)")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(Theme.securityColor(for: pwStrength.score))
                                    .fixedSize()
                            }
                        }

                        SecureField("Confirm master password (min 12 chars)", text: $confirmPassword)
                            .textFieldStyle(.plain)
                            .font(.system(size: 14, design: .monospaced))
                            .foregroundStyle(Theme.textPrimary)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 11)
                            .background(Theme.bgInput)
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(Theme.borderInput, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .onSubmit { submit() }

                        VStack(alignment: .leading, spacing: 8) {
                            if store.canUseTouchID {
                                Toggle("Enable Touch ID unlock", isOn: $enableTouchID)
                                    .toggleStyle(.checkbox)
                                    .font(.system(size: 12))
                                    .foregroundStyle(Theme.textSecondary)
                            }
                            Toggle("Include sample entries", isOn: $seedSamples)
                                .toggleStyle(.checkbox)
                                .font(.system(size: 12))
                                .foregroundStyle(Theme.textSecondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.top, 2)
                    }

                    if let error = store.errorMessage {
                        Text(error)
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.danger)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    HStack(spacing: 10) {
                        Button(action: submit) {
                            HStack(spacing: 8) {
                                if store.isBusy {
                                    ProgressView()
                                        .controlSize(.small)
                                        .colorScheme(colorScheme == .dark ? .light : .dark)
                                }
                                Text(store.hasExistingVault ? "Unlock" : "Create Vault")
                                    .font(.system(size: 13, weight: .semibold))
                            }
                            .frame(maxWidth: .infinity)
                            .frame(height: 36)
                            .background(Theme.bgButtonPrimary)
                            .foregroundStyle(Theme.textOnLight)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                        .buttonStyle(.plain)
                        .disabled(store.isBusy)

                        if store.hasExistingVault && store.biometryEnabled {
                            Button(action: { store.unlockWithTouchID() }) {
                                HStack(spacing: 6) {
                                    Image(systemName: "touchid")
                                        .font(.system(size: 14))
                                    Text("Touch ID")
                                        .font(.system(size: 13, weight: .medium))
                                }
                                .padding(.horizontal, 14)
                                .frame(height: 36)
                                .background(Theme.bgInput)
                                .foregroundStyle(Theme.textPrimary)
                                .overlay(
                                    RoundedRectangle(cornerRadius: 8)
                                        .stroke(Theme.borderInput, lineWidth: 1)
                                )
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                            }
                            .buttonStyle(.plain)
                            .disabled(store.isBusy)
                        }
                    }
                    .padding(.top, 4)
                }
                .frame(width: 320)
            }
        }
        .onAppear {
            isPasswordFocused = true
            if store.hasExistingVault && store.biometryEnabled && store.shouldAutoPromptBiometry && NSApp.isActive {
                store.unlockWithTouchID()
            }
        }
        .onDisappear {
            password = ""
            confirmPassword = ""
        }
    }

    private func submit() {
        guard !store.isBusy else { return }
        if store.hasExistingVault {
            let pw = password
            password = ""
            store.unlock(masterPassword: pw)
        } else {
            guard password == confirmPassword else {
                store.errorMessage = "Passwords do not match."
                return
            }
            let pw = password
            password = ""
            confirmPassword = ""
            store.createVault(
                masterPassword: pw,
                enableTouchID: enableTouchID && store.canUseTouchID,
                seedSamples: seedSamples
            )
        }
    }
}
