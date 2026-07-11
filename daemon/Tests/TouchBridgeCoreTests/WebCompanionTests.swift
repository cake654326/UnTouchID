import Foundation
import Testing
@testable import TouchBridgeCore

private enum WebCompanionTestError: Error {
    case pendingRequestNotFound
}

private func waitForPendingRequest(
    session: URLSession,
    baseURL: URL
) async throws -> WebCompanion.PendingRequestResponse {
    for _ in 0..<50 {
        let (data, response) = try await session.data(
            from: baseURL.appendingPathComponent("api/pending")
        )
        if (response as? HTTPURLResponse)?.statusCode == 200,
           let pending = try? JSONDecoder().decode(WebCompanion.PendingRequestResponse.self, from: data),
           !pending.requests.isEmpty {
            return pending
        }
        try await Task.sleep(nanoseconds: 20_000_000)
    }
    throw WebCompanionTestError.pendingRequestNotFound
}

@Test func webCompanionConfigCreatesAndReloadsProtectedCredentials() throws {
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("tb-web-config-\(UUID().uuidString)")
    let path = directory.appendingPathComponent("web-config.json").path
    defer { try? FileManager.default.removeItem(at: directory) }

    let created = try WebCompanionConfig.loadOrCreate(path: path)
    #expect(created.created)
    #expect(!created.config.username.isEmpty)
    #expect(created.config.password.count == 32)

    let attributes = try FileManager.default.attributesOfItem(atPath: path)
    let permissions = (attributes[.posixPermissions] as? NSNumber)?.intValue
    #expect(permissions == 0o600)

    let loaded = try WebCompanionConfig.loadOrCreate(path: path)
    #expect(!loaded.created)
    #expect(loaded.config.username == created.config.username)
    #expect(loaded.config.password == created.config.password)
}

@Test func webDashboardRequiresLoginAndApprovesPendingPAMRequest() async throws {
    let port = UInt16.random(in: 20_000...50_000)
    let config = WebCompanionConfig(
        username: "web-user",
        password: "test-password",
        sessionTimeoutSeconds: 60
    )
    let webCompanion = WebCompanion(port: port, config: config)
    try webCompanion.start()
    defer { webCompanion.stop() }

    for _ in 0..<50 where !webCompanion.isRunning {
        try await Task.sleep(nanoseconds: 20_000_000)
    }
    #expect(webCompanion.isRunning)

    let baseURL = URL(string: "http://127.0.0.1:\(port)")!
    let session = URLSession(configuration: .ephemeral)
    defer { session.invalidateAndCancel() }

    let (loginPage, loginPageResponse) = try await session.data(from: baseURL)
    #expect((loginPageResponse as? HTTPURLResponse)?.statusCode == 200)
    #expect(String(decoding: loginPage, as: UTF8.self).contains("Sign In"))

    let (_, unauthorizedResponse) = try await session.data(
        from: baseURL.appendingPathComponent("api/pending")
    )
    #expect((unauthorizedResponse as? HTTPURLResponse)?.statusCode == 401)

    var loginRequest = URLRequest(url: baseURL.appendingPathComponent("login"))
    loginRequest.httpMethod = "POST"
    loginRequest.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    loginRequest.httpBody = Data("username=web-user&password=test-password".utf8)
    let (dashboard, loginResponse) = try await session.data(for: loginRequest)
    #expect((loginResponse as? HTTPURLResponse)?.statusCode == 200)
    #expect(String(decoding: dashboard, as: UTF8.self).contains("Web Companion connected"))

    let logDirectory = FileManager.default.temporaryDirectory
        .appendingPathComponent("tb-web-audit-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: logDirectory) }
    let handler = WebCompanionAuthHandler(
        webCompanion: webCompanion,
        auditLog: AuditLog(logDirectory: logDirectory)
    )
    let authTask = Task {
        await handler.authenticateFromPAM(
            user: "test-user",
            service: "sudo",
            pid: 1234,
            timeout: 5
        )
    }

    let pending = try await waitForPendingRequest(session: session, baseURL: baseURL)
    let request = try #require(pending.requests.first)
    #expect(request.user == "test-user")
    #expect(request.service == "sudo")

    var approveRequest = URLRequest(
        url: baseURL.appendingPathComponent("approve/\(request.token)")
    )
    approveRequest.httpMethod = "POST"
    approveRequest.setValue(pending.csrfToken, forHTTPHeaderField: "X-CSRF-Token")
    let (_, approveResponse) = try await session.data(for: approveRequest)
    #expect((approveResponse as? HTTPURLResponse)?.statusCode == 200)

    let result = await authTask.value
    #expect(result.success)
    #expect(result.reason == nil)

    let (_, replayResponse) = try await session.data(for: approveRequest)
    #expect((replayResponse as? HTTPURLResponse)?.statusCode == 410)
}

@Test func webDashboardDenyReturnsPAMFailure() async throws {
    let port = UInt16.random(in: 20_000...50_000)
    let config = WebCompanionConfig(username: "web-user", password: "test-password")
    let webCompanion = WebCompanion(port: port, config: config)
    try webCompanion.start()
    defer { webCompanion.stop() }

    for _ in 0..<50 where !webCompanion.isRunning {
        try await Task.sleep(nanoseconds: 20_000_000)
    }

    let baseURL = URL(string: "http://127.0.0.1:\(port)")!
    let session = URLSession(configuration: .ephemeral)
    defer { session.invalidateAndCancel() }

    var loginRequest = URLRequest(url: baseURL.appendingPathComponent("login"))
    loginRequest.httpMethod = "POST"
    loginRequest.httpBody = Data("username=web-user&password=test-password".utf8)
    _ = try await session.data(for: loginRequest)

    let logDirectory = FileManager.default.temporaryDirectory
        .appendingPathComponent("tb-web-deny-audit-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: logDirectory) }
    let handler = WebCompanionAuthHandler(
        webCompanion: webCompanion,
        auditLog: AuditLog(logDirectory: logDirectory)
    )
    let authTask = Task {
        await handler.authenticateFromPAM(user: "test-user", service: "sudo", pid: 1234, timeout: 5)
    }
    let pending = try await waitForPendingRequest(session: session, baseURL: baseURL)
    let request = try #require(pending.requests.first)

    var denyRequest = URLRequest(url: baseURL.appendingPathComponent("deny/\(request.token)"))
    denyRequest.httpMethod = "POST"
    denyRequest.setValue(pending.csrfToken, forHTTPHeaderField: "X-CSRF-Token")
    let (_, denyResponse) = try await session.data(for: denyRequest)
    #expect((denyResponse as? HTTPURLResponse)?.statusCode == 200)

    let result = await authTask.value
    #expect(!result.success)
    #expect(result.reason == "denied_via_web")

    let timeoutTask = Task {
        await handler.authenticateFromPAM(user: "test-user", service: "sudo", pid: 5678, timeout: 1)
    }
    _ = try await waitForPendingRequest(session: session, baseURL: baseURL)
    let timeoutResult = await timeoutTask.value
    #expect(!timeoutResult.success)
    #expect(timeoutResult.reason == "denied_via_web")
}
