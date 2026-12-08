// SPDX-License-Identifier: AGPL-3.0-only
import Foundation
import Testing

@Suite("Draft SPL/2 conformance")
@MainActor
struct SPL2Tests {
    @Test func draftCorpus() async throws {
        let url = try #require(
            Bundle.module.url(forResource: "spl2", withExtension: "json", subdirectory: "Corpus/SPL2")
        )
        try await runSPL2Corpus(url: url)
    }
}
