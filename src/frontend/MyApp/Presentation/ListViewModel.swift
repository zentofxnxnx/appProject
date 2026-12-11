import Combine
import Foundation

@MainActor
final class CVEListViewModel: ObservableObject {
    @Published private(set) var records: [CVERecord] = []
    @Published private(set) var totalRecords = 0
    @Published private(set) var isLoading = false
    @Published private(set) var isLoadingMore = false
    @Published private(set) var isSyncing = false
    @Published private(set) var errorMessage: String?
    @Published private(set) var lastSyncDescription: String?

    private let repository: any CVERepository
    let canViewSyncStatus: Bool
    private let pageSize = 100
    private var currentPage = 0
    private var hasNextPage = false
    private var hasLoadedInitialRecords = false
    private var currentQuery = ""
    private var currentSeverity: CVESeverity?
    private var currentSort = "published_at_desc"
    private var activeRequestID = UUID()
    private var syncMonitor: Task<Void, Never>?

    init(repository: (any CVERepository)? = nil, canViewSyncStatus: Bool = true) {
        self.repository = repository ?? CVEAPIClient()
        self.canViewSyncStatus = canViewSyncStatus
    }

    var canLoadMore: Bool {
        hasNextPage && !isLoading && !isLoadingMore
    }

    func loadRecords(query: String, severity: CVESeverity?, sort: String) async {
        if hasLoadedInitialRecords {
            do {
                try await Task.sleep(for: .milliseconds(300))
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
        }

        await loadFirstPage(query: query, severity: severity, sort: sort)
    }

    func refreshRecordsIfLoaded() async {
        guard hasLoadedInitialRecords, !isLoading, !isLoadingMore else { return }
        await loadFirstPage(
            query: currentQuery,
            severity: currentSeverity,
            sort: currentSort
        )
    }

    func loadNextPage() async {
        guard canLoadMore else { return }
        let nextPage = currentPage + 1
        let query = currentQuery
        let severity = currentSeverity
        let sort = currentSort
        isLoadingMore = true
        errorMessage = nil
        defer { isLoadingMore = false }

        do {
            let page = try await repository.fetchPage(
                page: nextPage,
                size: pageSize,
                query: query,
                severity: severity,
                sort: sort
            )
            guard currentQuery == query,
                  currentSeverity == severity,
                  currentSort == sort,
                  currentPage + 1 == nextPage else {
                return
            }
            records.append(contentsOf: page.records)
            currentPage = page.page
            totalRecords = page.totalElements
            hasNextPage = page.hasNext
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func loadRecord(id: String) async {
        guard !isLoading else { return }
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }

        do {
            let record = try await repository.fetch(id: id)
            if let index = records.firstIndex(where: { $0.id == record.id }) {
                records[index] = record
            } else {
                records.insert(record, at: 0)
                totalRecords += 1
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func loadFirstPage(query: String, severity: CVESeverity?, sort: String) async {
        let requestID = UUID()
        activeRequestID = requestID
        isLoading = true
        errorMessage = nil
        defer {
            if activeRequestID == requestID {
                isLoading = false
            }
        }

        do {
            let page = try await repository.fetchPage(
                page: 0,
                size: pageSize,
                query: query,
                severity: severity,
                sort: sort
            )
            guard activeRequestID == requestID else { return }

            records = page.records
            currentPage = page.page
            totalRecords = page.totalElements
            hasNextPage = page.hasNext
            currentQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
            currentSeverity = severity
            currentSort = sort
            hasLoadedInitialRecords = true

            await refreshSyncStatus()
        } catch {
            guard activeRequestID == requestID else { return }
            errorMessage = error.localizedDescription
        }
    }

    private func refreshSyncStatus() async {
        guard canViewSyncStatus else { return }
        do {
            let status = try await repository.fetchSyncStatus()
            apply(status)
            if status.running {
                startSyncMonitoring()
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func startSyncMonitoring() {
        guard syncMonitor == nil else { return }
        syncMonitor = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(5))
                    guard let self else { return }

                    let status = try await self.repository.fetchSyncStatus()
                    self.apply(status)
                    guard !status.running else { continue }

                    self.syncMonitor = nil
                    if status.lastError == nil {
                        await self.loadFirstPage(
                            query: self.currentQuery,
                            severity: self.currentSeverity,
                            sort: self.currentSort
                        )
                    }
                    return
                } catch is CancellationError {
                    return
                } catch {
                    self?.errorMessage = error.localizedDescription
                    self?.syncMonitor = nil
                    return
                }
            }
        }
    }

    private func apply(_ status: CVESyncStatus) {
        isSyncing = status.running
        if let value = status.lastSuccessfulSyncAt,
           let date = parseSyncDate(value) {
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "ru_RU")
            formatter.dateStyle = .medium
            formatter.timeStyle = .short
            lastSyncDescription = formatter.string(from: date)
        } else {
            lastSyncDescription = nil
        }

        if let lastError = status.lastError {
            errorMessage = "Синхронизация не выполнена: \(lastError)"
        }
    }

    private func parseSyncDate(_ value: String) -> Date? {
        let fractionalFormatter = ISO8601DateFormatter()
        fractionalFormatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractionalFormatter.date(from: value) ?? ISO8601DateFormatter().date(from: value)
    }
}
