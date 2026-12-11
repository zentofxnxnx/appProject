import SwiftUI

struct LoginScreen: View {
    @ObservedObject var authViewModel: AuthViewModel
    @State private var username = ""
    @State private var password = ""

    var body: some View {
        VStack(spacing: 22) {
            VStack(spacing: 12) {
                TextField("Login", text: $username)
                    .textContentType(.username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.next)
                    .padding(12)
                    .background(TerminalPalette.surface, in: RoundedRectangle(cornerRadius: 8))

                SecureField("Password", text: $password)
                    .textContentType(.password)
                    .submitLabel(.go)
                    .onSubmit(signIn)
                    .padding(12)
                    .background(TerminalPalette.surface, in: RoundedRectangle(cornerRadius: 8))
            }

            if let errorMessage = authViewModel.errorMessage {
                Text(errorMessage)
                    .font(.system(size: 13))
                    .foregroundStyle(TerminalPalette.critical)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            Button(action: signIn) {
                Group {
                    if authViewModel.isLoading {
                        ProgressView()
                            .tint(TerminalPalette.background)
                    } else {
                        Text("Auth")
                    }
                }
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(TerminalPalette.background)
                .frame(maxWidth: .infinity)
                .frame(height: 46)
                .background(TerminalPalette.accent, in: RoundedRectangle(cornerRadius: 8))
            }
            .disabled(authViewModel.isLoading)
        }
        .padding(24)
        .frame(maxWidth: 420)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background {
            CVEAtmosphere().ignoresSafeArea()
        }
    }

    private func signIn() {
        Task {
            await authViewModel.login(username: username, password: password)
        }
    }
}
