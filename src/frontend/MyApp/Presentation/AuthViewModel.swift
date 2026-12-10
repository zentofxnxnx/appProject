import Combine
import Foundation
import Security

@MainActor
final class AuthViewModel: ObservableObject {
    @Published private(set) var accessToken: String?
    @Published private(set) var currentUser: AuthenticatedUser?
    @Published private(set) var isLoading = false
    @Published private(set) var isRestoring = true
    @Published private(set) var errorMessage: String?
    @Published private(set) var sessionCheckMessage: String?

    private let tokenStore = KeychainTokenStore()
    private var didRestoreSession = false

    func restoreSession() async {
        guard !didRestoreSession else { return }
        didRestoreSession = true
        defer { isRestoring = false }

        do {
            guard let savedToken = try tokenStore.load() else { return }
            let user = try await client(for: savedToken).currentUser()
            accessToken = savedToken
            currentUser = user
            errorMessage = nil
            sessionCheckMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func login(username: String, password: String) async {
        guard !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !password.isEmpty else {
            errorMessage = "Введите логин и пароль."
            return
        }

        isLoading = true
        errorMessage = nil
        defer { isLoading = false }

        do {
            let response = try await CVEAPIClient().login(
                username: username.trimmingCharacters(in: .whitespacesAndNewlines),
                password: password
            )
            try tokenStore.save(response.accessToken)
            accessToken = response.accessToken
            currentUser = response.user
            sessionCheckMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func logout() {
        do {
            try tokenStore.delete()
            accessToken = nil
            currentUser = nil
            errorMessage = nil
            sessionCheckMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func makeAuthenticatedClient() -> CVEAPIClient {
        guard let accessToken else {
            return CVEAPIClient()
        }
        return client(for: accessToken)
    }

    func checkSession() async {
        guard let token = accessToken else { return }
        do {
            let user = try await client(for: token).currentUser()
            guard accessToken == token else { return }
            currentUser = user
            sessionCheckMessage = nil
        } catch {
            guard accessToken == token else { return }
            sessionCheckMessage = error.localizedDescription
        }
    }

    private func client(for token: String) -> CVEAPIClient {
        CVEAPIClient(accessToken: token) { [weak self] in
            self?.invalidateSession()
        }
    }

    private func invalidateSession() {
        do {
            try tokenStore.delete()
            accessToken = nil
            currentUser = nil
            sessionCheckMessage = nil
            errorMessage = "Токен истёк или учётная запись удалена. Войдите снова."
        } catch {
            accessToken = nil
            currentUser = nil
            sessionCheckMessage = nil
            errorMessage = error.localizedDescription
        }
    }
}

private struct KeychainTokenStore {
    private let service = Bundle.main.bundleIdentifier ?? "ru.zentofxnx.CVE"
    private let account = "access-token"

    func load() throws -> String? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess,
              let data = result as? Data,
              let token = String(data: data, encoding: .utf8) else {
            throw KeychainTokenError(status: status)
        }
        return token
    }

    func save(_ token: String) throws {
        let data = Data(token.utf8)
        let status = SecItemUpdate(
            baseQuery as CFDictionary,
            [kSecValueData as String: data] as CFDictionary
        )
        if status == errSecItemNotFound {
            var query = baseQuery
            query[kSecValueData as String] = data
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let addStatus = SecItemAdd(query as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw KeychainTokenError(status: addStatus)
            }
        } else if status != errSecSuccess {
            throw KeychainTokenError(status: status)
        }
    }

    func delete() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainTokenError(status: status)
        }
    }

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
    }
}

private struct KeychainTokenError: LocalizedError {
    let status: OSStatus

    var errorDescription: String? {
        "Не удалось безопасно сохранить данные входа (Keychain: \(status))."
    }
}
