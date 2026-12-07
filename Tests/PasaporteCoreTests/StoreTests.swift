import Foundation
import Testing

@testable import PasaporteCore

/// The cases of pasaporte-android's `CredentialMatcherTest`, with Mac bundle identifiers for apps.
struct CredentialMatcherTests {
    private let store = [
        "aveehealth/miro.com/parham",
        "huma/github.com/parham-huma",
        "websites/github.com/1995parham",
        "aut/accounts.aut.ac.ir/9531000",
        "telegram/main",
        "bank/mybank.com/me",
        "shop/amazon.co.uk/me",
        "dev/gitlab.com/parham/password",
        "passkeys/github.com/1995parham",
        "bank",
    ].map { PasswordStore.Item(name: $0) }

    private func names(_ target: CredentialMatcher.Target) -> [String] {
        CredentialMatcher.find(store, target: target).map(\.item.name)
    }

    @Test func aWebPageMatchesItsDomainFolderAndItsSubdomainsButNotLookalikes() {
        #expect(names(.web("https://www.miro.com/login")) == ["aveehealth/miro.com/parham"])
        #expect(names(.web("eu.miro.com")) == ["aveehealth/miro.com/parham"])
        #expect(names(.web("bank.com")).isEmpty)
        #expect(names(.web("evilmiro.com")).isEmpty)
    }

    @Test func everyAccountForASiteIsOfferedNamedByFileAndNoPasskeyEntry() {
        let matches = CredentialMatcher.find(store, target: .web("github.com"))
        #expect(Set(matches.map(\.username)) == ["1995parham", "parham-huma"])
        #expect(matches.allSatisfy { !$0.item.name.hasPrefix("passkeys/") })
    }

    @Test func siblingSubdomainsOfATwoPartSuffixStillMatch() {
        #expect(names(.web("portal.aut.ac.ir")) == ["aut/accounts.aut.ac.ir/9531000"])
        #expect(names(.web("other.ac.ir")).isEmpty)
        #expect(names(.web("www.amazon.co.uk")) == ["shop/amazon.co.uk/me"])
    }

    @Test func appsMatchThroughTheirReversedDomainOrABrandFolder() {
        #expect(
            names(.app("com.github.GitHubClient")) == ["huma/github.com/parham-huma", "websites/github.com/1995parham"])
        #expect(names(.app("org.telegram.desktop")) == ["telegram/main"])
        #expect(names(.app("com.apple.Safari")).isEmpty)
    }

    @Test func oneFolderPerAccountNamesTheAccountByItsFolder() {
        let matches = CredentialMatcher.find(store, target: .web("gitlab.com"))
        #expect(matches.map(\.username) == ["parham"])
        #expect(CredentialMatcher.domain(of: matches[0].item) == "gitlab.com")
    }

    @Test func anAliasAndItsTargetAreOfferedOnce() {
        let aliased = [
            PasswordStore.Item(name: "snapp/mail/me"),
            PasswordStore.Item(name: "snapp/mail.snapp.cab/me", aliasOf: "snapp/mail/me"),
        ]
        #expect(CredentialMatcher.find(aliased, target: .web("mail.snapp.cab")).count == 1)
    }
}

struct PasswordStoreTests {
    @Test func listsEntriesFollowsAliasesInsideAndSkipsHiddenAndOutsideLinks() throws {
        let root = try temporaryDirectory()
        let outside = try temporaryDirectory()
        let fileManager = FileManager.default
        for name in ["mail/me", "web/example.com/alice", ".git/objects/x", "passkeys/example.com/alice"] {
            let url = root.appending(path: name + ".gpg")
            try fileManager.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data().write(to: url)
        }
        try Data().write(to: root.appending(path: "notes.txt"))
        try Data().write(to: outside.appending(path: "secret.gpg"))
        try fileManager.createSymbolicLink(
            at: root.appending(path: "mail.example.com"), withDestinationURL: root.appending(path: "mail"))
        try fileManager.createSymbolicLink(at: root.appending(path: "away"), withDestinationURL: outside)
        try fileManager.createSymbolicLink(
            at: root.appending(path: "web/loop"), withDestinationURL: root.appending(path: "web"))

        let items = PasswordStore(root: root).items()
        #expect(
            items.map(\.name) == [
                "mail.example.com/me", "mail/me", "passkeys/example.com/alice", "web/example.com/alice",
            ])
        #expect(items.first?.aliasOf == "mail/me")
        #expect(items[1].aliasOf == nil)
        #expect(PasswordStore(root: root.appending(path: "missing")).items().isEmpty)
    }
}
