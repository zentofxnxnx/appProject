import SwiftUI

struct MainScreen: View {
    @State private var selectedRecord: CVERecord?

    var body: some View {
        CVEListScreen(onSelectRecord: { selectedRecord = $0 })
            .background {
                CVEAtmosphere().ignoresSafeArea()
            }
            .fullScreenCover(item: $selectedRecord) { record in
                CVEDetailScreen(record: record)
            }
    }
}

#Preview {
    MainScreen()
}
