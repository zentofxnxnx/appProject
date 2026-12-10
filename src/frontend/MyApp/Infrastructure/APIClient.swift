import Foundation

struct CVEAPIClient: CVERepository {
    private static let defaultBaseURL = "http://127.0.0.1:8080/api/v1/cves"
    private static let cveIDPattern = /^CVE-\d{4}-\d{4,}$/

    private let session: URLSession

    init(session: URLSession = .shared) {
        self.session = session
    }

    static func isValidID(_ id: String) -> Bool {
        id.uppercased().wholeMatch(of: cveIDPattern) != nil
    }

    func fetchPage(
        page: Int,
        size: Int = 100,
        query: String,
        severity: CVESeverity?,
        sort: String
    ) async throws -> CVEPage {
        guard let endpoint = makeEndpoint() else {
            throw CVEAPIError.invalidConfiguration
        }

        var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false)
        var queryItems = [
            URLQueryItem(name: "page", value: String(page)),
            URLQueryItem(name: "size", value: String(size)),
            URLQueryItem(name: "sort", value: sort)
        ]
        if !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            queryItems.append(URLQueryItem(name: "query", value: query))
        }
        if let severity {
            queryItems.append(URLQueryItem(name: "severity", value: severity.apiValue))
        }
        components?.queryItems = queryItems
        guard let url = components?.url else {
            throw CVEAPIError.invalidConfiguration
        }

        let data = try await data(from: url)
        let response = try JSONDecoder().decode(CVEPageDTO.self, from: data)
        return CVEPage(
            records: response.records.map(\.record),
            page: response.page,
            totalElements: response.totalElements,
            hasNext: response.hasNext
        )
    }

    func fetch(id: String) async throws -> CVERecord {
        let normalizedID = id.uppercased()
        guard Self.isValidID(normalizedID) else {
            throw CVEAPIError.invalidCVEID
        }
        guard let endpoint = makeEndpoint() else {
            throw CVEAPIError.invalidConfiguration
        }

        let data = try await data(from: endpoint.appendingPathComponent(normalizedID))
        return try JSONDecoder().decode(CVERecordDTO.self, from: data).record
    }

    func fetchSyncStatus() async throws -> CVESyncStatus {
        guard let endpoint = makeEndpoint() else {
            throw CVEAPIError.invalidConfiguration
        }
        let data = try await data(from: endpoint.appendingPathComponent("sync/status"))
        return try JSONDecoder().decode(CVESyncStatus.self, from: data)
    }

    private func makeEndpoint() -> URL? {
        let configuredURL = Bundle.main.object(forInfoDictionaryKey: "CVEAPIBaseURL") as? String
            ?? Self.defaultBaseURL
        guard let url = URL(string: configuredURL),
              url.scheme == "http" || url.scheme == "https",
              url.host != nil else {
            return nil
        }
        return url
    }

    private func data(from url: URL) async throws -> Data {
        let (data, response) = try await session.data(from: url)
        guard let response = response as? HTTPURLResponse else {
            throw CVEAPIError.invalidResponse
        }
        guard (200...299).contains(response.statusCode) else {
            let apiError = try? JSONDecoder().decode(CVEAPIErrorResponse.self, from: data)
            throw CVEAPIError.server(
                statusCode: response.statusCode,
                message: apiError?.message
            )
        }
        return data
    }
}

private struct CVERecordDTO: Decodable {
    let id: String
    let title: String
    let summary: String
    let severity: String
    let cvssScore: Double?
    let date: String?
    let publishedAt: String?
    let affected: String
    let sourceUrl: String?

    var record: CVERecord {
        CVERecord(
            id: id,
            title: title,
            summary: summary,
            severity: .fromAPI(severity),
            cvssScore: cvssScore,
            date: Self.formattedDate(date),
            publishedAt: Self.formattedPublishedAt(publishedAt),
            publishedAtCompact: Self.compactPublishedAt(publishedAt) ?? Self.compactDate(date),
            affected: affected,
            sourceURL: Self.officialSourceURL(sourceUrl)
        )
    }

    private static func formattedDate(_ value: String?) -> String {
        guard let value else { return "Не указана" }

        let parser = DateFormatter()
        parser.locale = Locale(identifier: "en_US_POSIX")
        parser.dateFormat = "yyyy-MM-dd"
        guard let date = parser.date(from: value) else { return value }

        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "ru_RU")
        formatter.dateStyle = .medium
        return formatter.string(from: date)
    }

    private static func formattedPublishedAt(_ value: String?) -> String? {
        guard let value, let date = parsedPublishedAt(value) else { return value }

        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "ru_RU")
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.timeZone = .current
        return formatter.string(from: date)
    }

    private static func compactPublishedAt(_ value: String?) -> String? {
        guard let value, let date = parsedPublishedAt(value) else { return nil }

        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "dd/MM/yy HH:mm"
        formatter.timeZone = .current
        return formatter.string(from: date)
    }

    private static func compactDate(_ value: String?) -> String? {
        guard let value else { return nil }

        let parser = DateFormatter()
        parser.locale = Locale(identifier: "en_US_POSIX")
        parser.dateFormat = "yyyy-MM-dd"
        parser.timeZone = TimeZone(secondsFromGMT: 0)
        guard let date = parser.date(from: value) else { return nil }

        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "dd/MM/yy"
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.string(from: date)
    }

    private static func parsedPublishedAt(_ value: String) -> Date? {
        let fractionalParser = ISO8601DateFormatter()
        fractionalParser.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractionalParser.date(from: value) ?? ISO8601DateFormatter().date(from: value)
    }

    private static func officialSourceURL(_ value: String?) -> URL? {
        guard let value,
              let url = URL(string: value),
              url.scheme == "https",
              url.host == "www.cve.org" else {
            return nil
        }
        return url
    }
}

private struct CVEPageDTO: Decodable {
    let records: [CVERecordDTO]
    let page: Int
    let totalElements: Int
    let hasNext: Bool
}

private struct CVEAPIErrorResponse: Decodable {
    let message: String
}

private enum CVEAPIError: LocalizedError {
    case invalidCVEID
    case invalidConfiguration
    case invalidResponse
    case server(statusCode: Int, message: String?)

    var errorDescription: String? {
        switch self {
        case .invalidCVEID:
            "Введите CVE-ID в формате CVE-2024-12345."
        case .invalidConfiguration:
            "Некорректно настроен адрес CVE backend."
        case .invalidResponse:
            "Backend вернул некорректный ответ."
        case let .server(statusCode, message):
            message ?? "Ошибка backend: HTTP \(statusCode)."
        }
    }
}
