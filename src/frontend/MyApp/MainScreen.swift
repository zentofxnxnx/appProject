import SwiftUI

struct MainScreen: View {
    @StateObject private var authViewModel = AuthViewModel()
    @State private var selectedRecord: CVERecord?
    @Environment(\.scenePhase) private var scenePhase

    private var shouldMonitorSession: Bool {
        scenePhase == .active && authViewModel.accessToken != nil
    }

    var body: some View {
        Group {
            if authViewModel.isRestoring {
                ProgressView("Проверка входа…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(CVEAtmosphere().ignoresSafeArea())
            } else if let user = authViewModel.currentUser,
                      authViewModel.accessToken != nil {
                VStack(spacing: 0) {
                    HStack(spacing: 10) {
                        Spacer()
                        Button("Выйти", action: authViewModel.logout)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(TerminalPalette.accent)
                    }
                    .padding(.horizontal, 20)
                    .frame(maxWidth: 680)
                    .frame(maxWidth: .infinity)
                    .frame(height: 42)

                    if let sessionCheckMessage = authViewModel.sessionCheckMessage {
                        Text("Не удалось проверить вход: \(sessionCheckMessage)")
                            .font(.system(size: 12))
                            .foregroundStyle(TerminalPalette.critical)
                            .padding(.horizontal, 20)
                            .padding(.bottom, 8)
                            .frame(maxWidth: 680, alignment: .leading)
                            .frame(maxWidth: .infinity, alignment: .center)
                    }

                    CVEListScreen(
                        repository: authViewModel.makeAuthenticatedClient(),
                        canViewSyncStatus: user.isAdmin,
                        onSelectRecord: { selectedRecord = $0 }
                    )
                }
                .background {
                    CVEAtmosphere().ignoresSafeArea()
                }
                .fullScreenCover(item: $selectedRecord) { record in
                    CVEDetailScreen(record: record)
                }
            } else {
                LoginScreen(authViewModel: authViewModel)
            }
        }
        .task {
            await authViewModel.restoreSession()
        }
        .task(id: shouldMonitorSession) {
            guard shouldMonitorSession else { return }
            while !Task.isCancelled, shouldMonitorSession {
                do {
                    try await Task.sleep(for: .seconds(5))
                } catch {
                    return
                }
                guard shouldMonitorSession else { return }
                await authViewModel.checkSession()
            }
        }
    }
}

#Preview {
    MainScreen()
}
