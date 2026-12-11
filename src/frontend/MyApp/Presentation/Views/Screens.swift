import SwiftUI

private enum CVESortOrder {
    case newestFirst
    case highestFirst
    case lowestFirst

    var title: String {
        switch self {
        case .newestFirst: "Новые ↓"
        case .highestFirst: "Баллы ↓"
        case .lowestFirst: "Баллы ↑"
        }
    }

    var apiValue: String {
        switch self {
        case .newestFirst: "published_at_desc"
        case .highestFirst: "cvss_desc"
        case .lowestFirst: "cvss_asc"
        }
    }
}

struct CVEListScreen: View {
    let onSelectRecord: (CVERecord) -> Void

    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var viewModel: CVEListViewModel
    @State private var searchText = ""
    @State private var selectedSeverity: CVESeverity?
    @State private var sortOrder: CVESortOrder = .newestFirst

    init(
        repository: any CVERepository,
        canViewSyncStatus: Bool,
        onSelectRecord: @escaping (CVERecord) -> Void
    ) {
        self.onSelectRecord = onSelectRecord
        _viewModel = StateObject(wrappedValue: CVEListViewModel(
            repository: repository,
            canViewSyncStatus: canViewSyncStatus
        ))
    }

    private var filteredRecords: [CVERecord] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)

        return viewModel.records.filter { record in
            let matchesSeverity = selectedSeverity == nil || record.severity == selectedSeverity
            let matchesQuery = query.isEmpty 
                || record.id.localizedCaseInsensitiveContains(query)
                || record.title.localizedCaseInsensitiveContains(query)
                || record.summary.localizedCaseInsensitiveContains(query)
                || record.affected.localizedCaseInsensitiveContains(query)
            return matchesSeverity && matchesQuery
        }
    }

    private var filterKey: String {
        "\(searchText)|\(selectedSeverity?.apiValue ?? "")|\(sortOrder.apiValue)"
    }

    private var requestedCVEID: String? {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return CVEAPIClient.isValidID(query) ? query.uppercased() : nil
    }

    var body: some View {
        ScrollView(showsIndicators: false) {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .firstTextBaseline) {
                    Spacer()
                    Text("\(filteredRecords.count) из \(viewModel.totalRecords)")
                        .font(.system(size: 12, weight: .regular))
                        .foregroundStyle(TerminalPalette.dim)
                }

                VStack(alignment: .leading, spacing: 4) {
                    if viewModel.canViewSyncStatus {
                        if viewModel.isSyncing {
                            Text("Обновление на сервере · сохранённые записи доступны")
                        } else if let lastSyncDescription = viewModel.lastSyncDescription {
                            Text("Синхронизировано: \(lastSyncDescription)")
                        }
                    }
                }
                .font(.system(size: 12))
                .foregroundStyle(TerminalPalette.dim)

                HStack(spacing: 10) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 14))
                        .foregroundStyle(TerminalPalette.dim)
                    TextField("ID, продукт или описание", text: $searchText)
                        .font(.system(size: 14))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .accessibilityLabel("Поиск по ID, продукту или описанию")

                    if !searchText.isEmpty {
                        Button {
                            searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 15))
                                .foregroundStyle(TerminalPalette.dim)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Очистить поиск")
                    }
                }
                .padding(.horizontal, 10)
                .frame(height: 38)
                .background(TerminalPalette.surface, in: RoundedRectangle(cornerRadius: 7))
                .overlay {
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(TerminalPalette.border.opacity(0.65), lineWidth: 0.5)
                }

                HStack {
                    Menu {
                        Button("Все уровни") {
                            selectedSeverity = nil
                        }
                        Divider()
                        ForEach(CVESeverity.allCases) { severity in
                            Button(severity.rawValue) {
                                selectedSeverity = severity
                            }
                        }
                    } label: {
                        HStack(spacing: 7) {
                            Text("Критичность")
                                .foregroundStyle(TerminalPalette.dim)
                            Text(selectedSeverity?.shortName ?? "Все уровни")
                                .foregroundStyle(selectedSeverity?.color ?? TerminalPalette.accent)
                            Text("⌄")
                                .foregroundStyle(TerminalPalette.dim)
                        }
                        .font(.system(size: 11, weight: .medium))
                    }
                    .accessibilityLabel("Фильтр по уровню критичности")

                    Spacer()

                    Menu {
                        Button("Сначала новые") {
                            sortOrder = .newestFirst
                        }
                        Button("Сначала выше") {
                            sortOrder = .highestFirst
                        }
                        Button("Сначала ниже") {
                            sortOrder = .lowestFirst
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "arrow.up.arrow.down")
                            Text(sortOrder.title)
                        }
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(TerminalPalette.accent)
                    }
                    .accessibilityLabel("Сортировка CVE")

                    if selectedSeverity != nil {
                        Button("Сбросить") {
                            selectedSeverity = nil
                        }
                        .font(.system(size: 11))
                        .foregroundStyle(TerminalPalette.dim)
                        .buttonStyle(.plain)
                    }
                }

                if let errorMessage = viewModel.errorMessage {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(errorMessage)
                            .font(.system(size: 12))
                            .foregroundStyle(TerminalPalette.critical)
                        Button("Повторить") {
                            Task {
                                if let requestedCVEID,
                                   !viewModel.records.contains(where: { $0.id == requestedCVEID }) {
                                    await viewModel.loadRecord(id: requestedCVEID)
                                } else {
                                    await viewModel.loadRecords(
                                        query: searchText,
                                        severity: selectedSeverity,
                                        sort: sortOrder.apiValue
                                    )
                                }
                            }
                        }
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(TerminalPalette.accent)
                        .disabled(viewModel.isLoading)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                if filteredRecords.isEmpty {
                    VStack(alignment: .leading, spacing: 12) {
                        if viewModel.isLoading || viewModel.isSyncing {
                            ProgressView(viewModel.isSyncing ? "Первичная загрузка CVE…" : "Загрузка CVE…")
                                .font(.system(size: 13))
                                .tint(TerminalPalette.accent)
                        } else if let requestedCVEID,
                                  !viewModel.records.contains(where: { $0.id == requestedCVEID }) {
                            Text("Записи нет среди загруженных. Можно запросить её по ID.")
                                .font(.system(size: 13))
                                .foregroundStyle(TerminalPalette.dim)
                            Button("Загрузить \(requestedCVEID)") {
                                Task {
                                    await viewModel.loadRecord(id: requestedCVEID)
                                }
                            }
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(TerminalPalette.accent)
                        } else if viewModel.records.isEmpty {
                            Text("Нет загруженных записей.")
                                .font(.system(size: 13))
                                .foregroundStyle(TerminalPalette.dim)
                        } else {
                            Text("Ничего не найдено. Измените запрос или уровень критичности.")
                                .font(.system(size: 13))
                                .foregroundStyle(TerminalPalette.dim)
                        }
                    }
                    .padding(.vertical, 18)
                } else {
                    LazyVStack(spacing: 0) {
                        ForEach(filteredRecords) { record in
                            CVEListRow(record: record) {
                                onSelectRecord(record)
                            }
                            .onAppear {
                                if record.id == viewModel.records.last?.id {
                                    Task {
                                        await viewModel.loadNextPage()
                                    }
                                }
                            }
                        }
                        if viewModel.isLoadingMore {
                            ProgressView()
                                .padding(.vertical, 16)
                        }
                    }
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 22)
            .padding(.bottom, 28)
            .frame(maxWidth: 680)
            .frame(maxWidth: .infinity)
        }
        .background {
            CVEAtmosphere().ignoresSafeArea()
        }
        .task(id: filterKey) {
            await viewModel.loadRecords(
                query: searchText,
                severity: selectedSeverity,
                sort: sortOrder.apiValue
            )
        }
        .task(id: scenePhase) {
            guard scenePhase == .active else { return }
            await viewModel.refreshRecordsIfLoaded()

            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(15 * 60))
                } catch {
                    return
                }
                await viewModel.refreshRecordsIfLoaded()
            }
        }
    }
}

struct CVEDetailScreen: View {
    let record: CVERecord
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("CVE")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(TerminalPalette.text)
                Spacer()
                Button("Закрыть") {
                    dismiss()
                }
                .font(.system(size: 12))
                .foregroundStyle(TerminalPalette.accent)
            }
            .padding(.horizontal, 20)
            .frame(height: 48)
            .overlay(alignment: .bottom) {
                Rectangle().fill(TerminalPalette.border).frame(height: 0.5)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(alignment: .firstTextBaseline) {
                            Text(record.id)
                                .font(.system(size: 12, weight: .medium, design: .monospaced))
                                .foregroundStyle(TerminalPalette.accent)
                                .textSelection(.enabled)
                            Spacer()
                            CVESeverityLabel(severity: record.severity)
                        }

                        Text(record.title)
                            .font(.system(size: 25, weight: .semibold))
                            .foregroundStyle(TerminalPalette.text)
                    }
                    .padding(16)
                    .background(TerminalPalette.surface)

                    CVSSScale(record: record)
                        .padding(.horizontal, 16)

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Описание")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(TerminalPalette.dim)
                        Text(record.summary)
                            .font(.system(size: 15))
                            .foregroundStyle(TerminalPalette.text)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(16)
                    .background(TerminalPalette.surface)

                    VStack(spacing: 0) {
                        CVEDetailField(label: "Продукт", value: record.affected)
                        CVEDetailField(label: "Опубликовано", value: record.publishedAt ?? record.date)
                    }
                    .padding(.horizontal, 16)
                    .background(TerminalPalette.surface)
                }
                .padding(20)
                .frame(maxWidth: 680)
                .frame(maxWidth: .infinity)
            }
        }
        .background {
            CVEAtmosphere().ignoresSafeArea()
        }
    }
}

private struct CVEListRow: View {
    let record: CVERecord
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 7) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(record.id)
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundStyle(TerminalPalette.accent)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                    Spacer(minLength: 0)
                    CVESeverityLabel(severity: record.severity)
                }

                Text(record.title)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(TerminalPalette.text)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .multilineTextAlignment(.leading)

                CVSSScale(record: record)

                if let publishedAt = record.publishedAtCompact {
                    HStack {
                        Spacer(minLength: 0)
                        HStack(spacing: 5) {
                            Image(systemName: "clock")
                            Text(publishedAt)
                                .monospacedDigit()
                        }
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(TerminalPalette.dim)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(
                            TerminalPalette.background,
                            in: RoundedRectangle(cornerRadius: 5)
                        )
                    }
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 13)
            .background(TerminalPalette.surface)
            .overlay(alignment: .bottom) {
                Rectangle().fill(TerminalPalette.border).frame(height: 0.5)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct CVSSScale: View {
    let record: CVERecord

    private var progress: Double? {
        guard let score = record.cvssScore else { return nil }
        return min(max(score, 0), 10) / 10
    }

    var body: some View {
        VStack(spacing: 5) {
            HStack {
                Text("CVSS")
                    .foregroundStyle(TerminalPalette.dim)
                Spacer()
                Text(record.cvssScore.map { _ in "\(record.cvssScoreText) / 10" } ?? "Нет оценки")
                    .foregroundStyle(record.severity.color)
            }
            .font(.system(size: 11, weight: .semibold, design: .monospaced))

            GeometryReader { geometry in
                ZStack(alignment: .leading) {
                    Rectangle().fill(TerminalPalette.border.opacity(0.55))
                    if let progress {
                        Rectangle()
                            .fill(record.severity.color)
                            .frame(width: geometry.size.width * progress)
                    }
                }
            }
            .frame(height: 3)

            HStack {
                Text("0.0")
                Spacer()
                Text("10.0")
            }
            .font(.system(size: 8, weight: .regular, design: .monospaced))
            .foregroundStyle(TerminalPalette.dim)
        }
    }
}

private struct CVESeverityLabel: View {
    let severity: CVESeverity

    var body: some View {
        HStack(spacing: 6) {
            Rectangle()
                .fill(severity.color)
                .frame(width: 3, height: 12)
            Text(severity.shortName)
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(severity.color)
        }
        .fixedSize()
    }
}

private struct CVEDetailField: View {
    let label: String
    let value: String
    var link: URL? = nil

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.system(size: 12))
                .foregroundStyle(TerminalPalette.dim)
                .frame(width: 70, alignment: .leading)
            if let link {
                Link(value, destination: link)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundStyle(TerminalPalette.accent)
            } else {
                Text(value)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundStyle(TerminalPalette.text)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 12)
        .overlay(alignment: .top) {
            Rectangle().fill(TerminalPalette.border).frame(height: 0.5)
        }
    }
}
