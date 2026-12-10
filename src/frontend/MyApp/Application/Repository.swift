protocol CVERepository {
    func fetchPage(
        page: Int,
        size: Int,
        query: String,
        severity: CVESeverity?,
        sort: String
    ) async throws -> CVEPage

    func fetch(id: String) async throws -> CVERecord

    func fetchSyncStatus() async throws -> CVESyncStatus
}
