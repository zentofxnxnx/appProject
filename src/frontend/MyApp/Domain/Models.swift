import SwiftUI

#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

enum CVESeverity: String, CaseIterable, Identifiable {
    case critical = "Критическая"
    case high = "Высокая"
    case medium = "Средняя"
    case low = "Низкая"
    case unknown = "Неизвестно"

    var id: String { rawValue }

    var shortName: String {
        switch self {
        case .critical: "Критич."
        case .high: "Высокий"
        case .medium: "Средний"
        case .low: "Низкий"
        case .unknown: "Нет оценки"
        }
    }

    var color: Color {
        switch self {
        case .critical: TerminalPalette.critical
        case .high: TerminalPalette.high
        case .medium: TerminalPalette.amber
        case .low: TerminalPalette.sage
        case .unknown: TerminalPalette.dim
        }
    }

    var apiValue: String {
        switch self {
        case .critical: "CRITICAL"
        case .high: "HIGH"
        case .medium: "MEDIUM"
        case .low: "LOW"
        case .unknown: "UNKNOWN"
        }
    }

    static func fromAPI(_ value: String) -> Self {
        switch value.uppercased() {
        case "CRITICAL": .critical
        case "HIGH": .high
        case "MEDIUM": .medium
        case "LOW": .low
        default: .unknown
        }
    }
}

struct CVERecord: Identifiable, Hashable {
    let id: String
    let title: String
    let summary: String
    let severity: CVESeverity
    let cvssScore: Double?
    let date: String
    let publishedAt: String?
    let publishedAtCompact: String?
    let affected: String
    let sourceURL: URL?

    var cvssScoreText: String {
        guard let cvssScore else { return "—" }
        return cvssScore.formatted(
            .number
                .precision(.fractionLength(1))
                .locale(Locale(identifier: "ru_RU"))
        )
    }
}

struct CVEPage {
    let records: [CVERecord]
    let page: Int
    let totalElements: Int
    let hasNext: Bool
}

struct CVESyncStatus: Decodable {
    let running: Bool
    let lastSuccessfulSyncAt: String?
    let lastError: String?
    let lastSyncRecordCount: Int
}

struct AuthenticatedUser: Decodable, Equatable {
    let username: String
    let roles: [String]

    var isAdmin: Bool {
        roles.contains("ADMIN")
    }

    var roleDescription: String {
        roles.joined(separator: ", ")
    }
}

struct LoginResponse: Decodable {
    let accessToken: String
    let tokenType: String
    let expiresAt: String
    let username: String
    let roles: [String]

    var user: AuthenticatedUser {
        AuthenticatedUser(username: username, roles: roles)
    }
}

enum TerminalPalette {
    #if canImport(UIKit)
    static let background = Color(uiColor: .systemGroupedBackground)
    static let surface = Color(uiColor: .secondarySystemGroupedBackground)
    static let border = Color(uiColor: .separator)
    #elseif canImport(AppKit)
    static let background = Color(nsColor: .underPageBackgroundColor)
    static let surface = Color(nsColor: .controlBackgroundColor)
    static let border = Color(nsColor: .separatorColor)
    #else
    static let background = Color.primary.opacity(0.06)
    static let surface = Color.primary.opacity(0.02)
    static let border = Color.primary.opacity(0.15)
    #endif

    static let accent = Color.accentColor
    static let sage = Color.green
    static let amber = Color.yellow
    static let critical = Color.red
    static let high = Color.orange
    static let text = Color.primary
    static let dim = Color.secondary
}

struct CVEAtmosphere: View {
    var body: some View {
        TerminalPalette.background
        .accessibilityHidden(true)
        .allowsHitTesting(false)
    }
}
