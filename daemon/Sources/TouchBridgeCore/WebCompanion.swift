import Foundation
import Network
import OSLog

/// Web Companion — approve PAM authentication requests from a logged-in browser.
///
/// The dashboard is intentionally protected by a cookie-based login. Pending
/// request tokens are only returned to an authenticated dashboard session.
public final class WebCompanion: @unchecked Sendable {
    private let logger = Logger(subsystem: "dev.touchbridge", category: "WebCompanion")

    private let port: UInt16
    private let config: WebCompanionConfig
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "dev.touchbridge.webcompanion")
    private let lock = NSLock()

    private var pendingRequests: [String: PendingWebAuth] = [:]
    private var sessions: [String: WebSession] = [:]

    public var onAuthApproved: ((String) -> Void)?
    public var onAuthDenied: ((String) -> Void)?

    struct PendingWebAuth {
        let token: String
        let user: String
        let service: String
        let createdAt: Date
        let expiresAt: Date
        let continuation: CheckedContinuation<Bool, Never>
    }

    private struct WebSession {
        let csrfToken: String
        let expiresAt: Date
    }

    struct PendingRequestItem: Codable {
        let token: String
        let user: String
        let service: String
        let expiresAt: TimeInterval
    }

    struct PendingRequestResponse: Codable {
        let requests: [PendingRequestItem]
        let csrfToken: String
    }

    private struct HTTPRequest {
        let method: String
        let path: String
        let headers: [String: String]
        let body: String
    }

    public private(set) var isRunning: Bool = false

    public init(port: UInt16 = 7070, config: WebCompanionConfig) {
        self.port = port
        self.config = config
    }

    public var dashboardURL: String {
        let host = getLocalIPAddress() ?? "localhost"
        return "http://\(host):\(port)/"
    }

    // MARK: - Server Lifecycle

    public func start() throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true

        listener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: port)!)
        listener?.newConnectionHandler = { [weak self] connection in
            self?.handleConnection(connection)
        }
        let serverPort = port
        listener?.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.logger.info("Web companion listening on port \(serverPort)")
                self?.isRunning = true
            case .failed(let error):
                self?.logger.error("Web companion failed: \(error.localizedDescription)")
                self?.isRunning = false
            default:
                break
            }
        }
        listener?.start(queue: queue)
        logger.info("Web companion starting on port \(serverPort)")
    }

    public func stop() {
        listener?.cancel()
        listener = nil
        isRunning = false

        lock.lock()
        let requests = Array(pendingRequests.values)
        pendingRequests.removeAll()
        sessions.removeAll()
        lock.unlock()

        for request in requests {
            request.continuation.resume(returning: false)
        }
        logger.info("Web companion stopped")
    }

    // MARK: - Auth Request Management

    /// Add a request to the authenticated dashboard and wait for its decision.
    public func requestAuthentication(
        user: String,
        service: String,
        timeout: TimeInterval
    ) async -> Bool {
        let token = randomHex(byteCount: 32)
        let effectiveTimeout = max(1, timeout)
        let createdAt = Date()
        let expiresAt = createdAt.addingTimeInterval(effectiveTimeout)

        return await withCheckedContinuation { continuation in
            let request = PendingWebAuth(
                token: token,
                user: user,
                service: service,
                createdAt: createdAt,
                expiresAt: expiresAt,
                continuation: continuation
            )

            lock.lock()
            pendingRequests[token] = request
            lock.unlock()

            displayAuthRequest(user: user, service: service, timeout: effectiveTimeout)

            queue.asyncAfter(deadline: .now() + effectiveTimeout) { [weak self] in
                self?.expireRequest(token: token)
            }
        }
    }

    private func displayAuthRequest(user: String, service: String, timeout: TimeInterval) {
        print("")
        print("  ╔══════════════════════════════════════════════════╗")
        print("  ║  TouchBridge — Web Authentication               ║")
        print("  ╠══════════════════════════════════════════════════╣")
        print("  ║                                                  ║")
        print("  ║  Sign in to the Web Companion dashboard:        ║")
        print("  ║                                                  ║")
        print("  ║  \(dashboardURL.padding(toLength: 48, withPad: " ", startingAt: 0))║")
        print("  ║                                                  ║")
        print("  ║  Request: \(service.padding(toLength: 39, withPad: " ", startingAt: 0))║")
        print("  ║  User:    \(user.padding(toLength: 39, withPad: " ", startingAt: 0))║")
        print("  ║                                                  ║")
        let expiryText = "Expires in \(Int(timeout)) seconds"
        print("  ║  \(expiryText.padding(toLength: 48, withPad: " ", startingAt: 0))║")
        print("  ╚══════════════════════════════════════════════════╝")
        print("")
    }

    // MARK: - HTTP Handling

    private func handleConnection(_ connection: NWConnection) {
        connection.start(queue: queue)
        receiveRequest(connection, accumulated: Data())
    }

    private func receiveRequest(_ connection: NWConnection, accumulated: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self] data, _, isComplete, error in
            guard let self, error == nil else {
                connection.cancel()
                return
            }

            var buffer = accumulated
            if let data { buffer.append(data) }

            if self.isCompleteHTTPRequest(buffer) {
                let raw = String(data: buffer, encoding: .utf8) ?? ""
                let response = self.routeRequest(raw)
                connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in
                    connection.cancel()
                })
                return
            }

            if isComplete || buffer.count >= 65_536 {
                let response = self.httpResponse(status: 413, body: "Request Too Large")
                connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in
                    connection.cancel()
                })
                return
            }

            self.receiveRequest(connection, accumulated: buffer)
        }
    }

    private func isCompleteHTTPRequest(_ data: Data) -> Bool {
        let delimiter = Data("\r\n\r\n".utf8)
        guard let headerRange = data.range(of: delimiter) else { return false }
        let headerData = data[..<headerRange.lowerBound]
        let headers = String(decoding: headerData, as: UTF8.self)
        let contentLength = headers
            .components(separatedBy: "\r\n")
            .first(where: { $0.lowercased().hasPrefix("content-length:") })
            .flatMap { Int($0.split(separator: ":", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces)) }
            ?? 0
        return data.count >= headerRange.upperBound + contentLength
    }

    private func routeRequest(_ raw: String) -> String {
        guard let request = parseRequest(raw) else {
            return httpResponse(status: 400, body: "Bad Request")
        }

        if request.method == "POST", request.path == "/login" {
            return handleLogin(request)
        }

        let session = authenticatedSession(request)

        if request.method == "GET", request.path == "/" {
            guard let session else {
                return httpResponse(status: 200, html: loginPageHTML(error: nil))
            }
            return httpResponse(status: 200, html: dashboardPageHTML(session: session))
        }

        if request.method == "POST", request.path == "/logout" {
            guard let session, validCSRF(request, session: session) else {
                return httpResponse(status: 403, body: "Forbidden")
            }
            removeSession(request)
            return redirectResponse(to: "/", clearSession: true)
        }

        if request.method == "GET", request.path == "/api/pending" {
            guard let session else {
                return jsonResponse(status: 401, json: #"{"error":"unauthorized"}"#)
            }
            return pendingRequestsResponse(session: session)
        }

        if request.method == "POST", request.path.hasPrefix("/approve/") {
            guard let session, validCSRF(request, session: session) else {
                return jsonResponse(status: 403, json: #"{"error":"forbidden"}"#)
            }
            let token = String(request.path.dropFirst("/approve/".count))
            return handleDecision(token: token, approved: true)
        }

        if request.method == "POST", request.path.hasPrefix("/deny/") {
            guard let session, validCSRF(request, session: session) else {
                return jsonResponse(status: 403, json: #"{"error":"forbidden"}"#)
            }
            let token = String(request.path.dropFirst("/deny/".count))
            return handleDecision(token: token, approved: false)
        }

        // Compatibility with previously printed one-time URLs. Login is still required,
        // and the authenticated dashboard discovers the pending token through its API.
        if request.method == "GET", request.path.hasPrefix("/auth/") {
            return redirectResponse(to: "/")
        }

        return httpResponse(status: 404, body: "Not Found")
    }

    private func parseRequest(_ raw: String) -> HTTPRequest? {
        let sections = raw.components(separatedBy: "\r\n\r\n")
        guard let headerSection = sections.first else { return nil }
        let lines = headerSection.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            let pair = line.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { continue }
            headers[String(pair[0]).lowercased()] = pair[1].trimmingCharacters(in: .whitespaces)
        }

        let rawPath = String(parts[1])
        let path = rawPath.split(separator: "?", maxSplits: 1).first.map(String.init) ?? rawPath
        let body = sections.dropFirst().joined(separator: "\r\n\r\n")
        return HTTPRequest(method: String(parts[0]), path: path, headers: headers, body: body)
    }

    // MARK: - Login and Sessions

    private func handleLogin(_ request: HTTPRequest) -> String {
        let values = formValues(request.body)
        let usernameMatches = constantTimeEqual(values["username"] ?? "", config.username)
        let passwordMatches = constantTimeEqual(values["password"] ?? "", config.password)

        guard usernameMatches && passwordMatches else {
            logger.warning("Web Companion login failed")
            return httpResponse(
                status: 401,
                html: loginPageHTML(error: "Invalid username or password")
            )
        }

        let sessionToken = randomHex(byteCount: 32)
        let session = WebSession(
            csrfToken: randomHex(byteCount: 32),
            expiresAt: Date().addingTimeInterval(config.sessionTimeoutSeconds)
        )
        lock.lock()
        sessions[sessionToken] = session
        lock.unlock()

        logger.info("Web Companion login succeeded")
        let maxAge = Int(config.sessionTimeoutSeconds)
        return redirectResponse(
            to: "/",
            cookie: "touchbridge_session=\(sessionToken); HttpOnly; SameSite=Strict; Path=/; Max-Age=\(maxAge)"
        )
    }

    private func authenticatedSession(_ request: HTTPRequest) -> WebSession? {
        guard let token = sessionToken(request) else { return nil }

        lock.lock()
        defer { lock.unlock() }
        guard let session = sessions[token] else { return nil }
        guard session.expiresAt > Date() else {
            sessions.removeValue(forKey: token)
            return nil
        }
        return session
    }

    private func sessionToken(_ request: HTTPRequest) -> String? {
        guard let cookie = request.headers["cookie"] else { return nil }
        for item in cookie.split(separator: ";") {
            let pair = item.trimmingCharacters(in: .whitespaces).split(separator: "=", maxSplits: 1)
            if pair.count == 2, pair[0] == "touchbridge_session" {
                return String(pair[1])
            }
        }
        return nil
    }

    private func removeSession(_ request: HTTPRequest) {
        guard let token = sessionToken(request) else { return }
        lock.lock()
        sessions.removeValue(forKey: token)
        lock.unlock()
    }

    private func validCSRF(_ request: HTTPRequest, session: WebSession) -> Bool {
        let supplied = request.headers["x-csrf-token"] ?? formValues(request.body)["_csrf"] ?? ""
        return constantTimeEqual(supplied, session.csrfToken)
    }

    // MARK: - Pending Requests

    private func pendingRequestsResponse(session: WebSession) -> String {
        let now = Date()
        lock.lock()
        let items = pendingRequests.values
            .filter { $0.expiresAt > now }
            .sorted { $0.createdAt < $1.createdAt }
            .map {
                PendingRequestItem(
                    token: $0.token,
                    user: $0.user,
                    service: $0.service,
                    expiresAt: $0.expiresAt.timeIntervalSince1970
                )
            }
        lock.unlock()

        let response = PendingRequestResponse(requests: items, csrfToken: session.csrfToken)
        let data = (try? JSONEncoder().encode(response)) ?? Data(#"{"requests":[]}"#.utf8)
        return jsonResponse(status: 200, json: String(decoding: data, as: UTF8.self))
    }

    private func handleDecision(token: String, approved: Bool) -> String {
        lock.lock()
        let request = pendingRequests.removeValue(forKey: token)
        lock.unlock()

        guard let request else {
            return jsonResponse(status: 410, json: #"{"error":"expired"}"#)
        }
        guard request.expiresAt > Date() else {
            request.continuation.resume(returning: false)
            logger.info("Web auth expired: \(request.service) for \(request.user)")
            return jsonResponse(status: 410, json: #"{"error":"expired"}"#)
        }

        request.continuation.resume(returning: approved)
        if approved {
            onAuthApproved?(token)
            logger.info("Web auth APPROVED: \(request.service) for \(request.user)")
        } else {
            onAuthDenied?(token)
            logger.info("Web auth DENIED: \(request.service) for \(request.user)")
        }

        return jsonResponse(status: 200, json: "{\"approved\":\(approved)}")
    }

    private func expireRequest(token: String) {
        lock.lock()
        let request = pendingRequests.removeValue(forKey: token)
        lock.unlock()

        if let request {
            request.continuation.resume(returning: false)
            logger.info("Web auth expired: \(request.service) for \(request.user)")
        }
    }

    // MARK: - Pages

    private func loginPageHTML(error: String?) -> String {
        let errorHTML = error.map { "<div class=\"error\">\(escapeHTML($0))</div>" } ?? ""
        return """
        <!DOCTYPE html>
        <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>TouchBridge — Sign In</title>
        <style>
        *{box-sizing:border-box}body{font-family:-apple-system,system-ui,sans-serif;background:#0a0a1a;color:#fff;
        min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;margin:0}
        .card{background:#1a1a2e;border-radius:20px;padding:32px;max-width:380px;width:100%}
        .icon{text-align:center;font-size:58px}.title{text-align:center;font-size:24px;font-weight:700;margin:8px 0}
        .sub{text-align:center;color:#9a9aaa;margin-bottom:24px}label{display:block;color:#b8b8c8;margin:12px 0 6px}
        input{width:100%;padding:14px;border:1px solid #34344a;border-radius:10px;background:#0a0a1a;color:#fff;font-size:16px}
        button{width:100%;padding:15px;border:0;border-radius:11px;background:#30d158;color:#07130a;font-weight:700;
        font-size:16px;margin-top:20px;cursor:pointer}.error{background:#3a1720;color:#ff9ca8;padding:12px;border-radius:10px;margin:14px 0}
        .warning{color:#77778a;font-size:12px;text-align:center;margin-top:18px;line-height:1.5}
        </style></head><body><main class="card">
        <div class="icon">🔐</div><div class="title">TouchBridge</div>
        <div class="sub">Sign in to approve authentication requests</div>
        \(errorHTML)
        <form method="POST" action="/login">
        <label for="username">Username</label><input id="username" name="username" autocomplete="username" required>
        <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Sign In</button>
        </form><div class="warning">Trusted local networks only. This server uses HTTP, not HTTPS.</div>
        </main></body></html>
        """
    }

    private func dashboardPageHTML(session: WebSession) -> String {
        return """
        <!DOCTYPE html>
        <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>TouchBridge — Authentication</title>
        <style>
        *{box-sizing:border-box}body{font-family:-apple-system,system-ui,sans-serif;background:#0a0a1a;color:#fff;
        min-height:100vh;margin:0;padding:20px}.shell{max-width:680px;margin:0 auto}.header{display:flex;justify-content:space-between;
        align-items:center;margin:12px 0 28px}.brand{font-size:23px;font-weight:750}.status{color:#30d158;font-size:13px}
        .empty{background:#151527;border:1px solid #292940;border-radius:16px;padding:46px 20px;text-align:center;color:#9090a4}
        .request{background:#1a1a2e;border:1px solid #30304a;border-radius:18px;padding:24px;margin-bottom:16px}
        .request h2{font-size:19px;margin:0 0 16px}.detail{background:#0d0d1d;border-radius:12px;padding:14px;margin-bottom:16px}
        .row{display:flex;justify-content:space-between;padding:7px 0}.label{color:#8d8da0}.value{font-weight:650}
        .actions{display:grid;grid-template-columns:1fr 1fr;gap:10px}.actions button,.logout{padding:14px;border:0;border-radius:11px;
        font-size:15px;font-weight:700;cursor:pointer}.approve{background:#30d158;color:#07130a}.deny{background:#303044;color:#ff6b75}
        .logout{background:transparent;color:#9999aa;padding:8px 4px}.expires{color:#858599;font-size:12px;margin-top:13px}
        </style></head><body><main class="shell">
        <header class="header"><div><div class="brand">🔐 TouchBridge</div><div class="status">● Web Companion connected</div></div>
        <form method="POST" action="/logout"><input type="hidden" name="_csrf" value="\(session.csrfToken)">
        <button class="logout" type="submit">Sign Out</button></form></header>
        <section id="requests"><div class="empty">Waiting for authentication requests…</div></section>
        </main><script>
        const csrfToken="\(session.csrfToken)";
        const container=document.getElementById("requests");
        function addTextRow(parent,label,value){const row=document.createElement("div");row.className="row";
          const l=document.createElement("span");l.className="label";l.textContent=label;
          const v=document.createElement("span");v.className="value";v.textContent=value;row.append(l,v);parent.append(row)}
        function render(items){container.replaceChildren();if(items.length===0){const e=document.createElement("div");e.className="empty";
          e.textContent="Waiting for authentication requests…";container.append(e);return}
          for(const item of items){const card=document.createElement("article");card.className="request";
            const title=document.createElement("h2");title.textContent="Authentication Request";card.append(title);
            const detail=document.createElement("div");detail.className="detail";addTextRow(detail,"Action",item.service);
            addTextRow(detail,"User",item.user);card.append(detail);const actions=document.createElement("div");actions.className="actions";
            const approve=document.createElement("button");approve.className="approve";approve.textContent="Approve";
            approve.onclick=()=>decide(item.token,"approve");const deny=document.createElement("button");deny.className="deny";
            deny.textContent="Deny";deny.onclick=()=>decide(item.token,"deny");actions.append(approve,deny);card.append(actions);
            const expires=document.createElement("div");expires.className="expires";
            expires.textContent=`Expires in ${Math.max(0,Math.ceil(item.expiresAt-Date.now()/1000))} seconds`;card.append(expires);container.append(card)}}
        async function refresh(){try{const response=await fetch("/api/pending",{cache:"no-store"});
          if(response.status===401){location.reload();return}if(response.ok){render((await response.json()).requests)}}catch{}}
        async function decide(token,action){const response=await fetch(`/${action}/${encodeURIComponent(token)}`,
          {method:"POST",headers:{"X-CSRF-Token":csrfToken}});if(response.status===401){location.reload();return}await refresh()}
        refresh();setInterval(refresh,1000);
        </script></body></html>
        """
    }

    // MARK: - Helpers

    private func getLocalIPAddress() -> String? {
        var address: String?
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }

        for ptr in sequence(first: firstAddr, next: { $0.pointee.ifa_next }) {
            let interface = ptr.pointee
            guard let socketAddress = interface.ifa_addr else { continue }
            if socketAddress.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: interface.ifa_name)
                if name == "en0" || name == "en1" {
                    var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    getnameinfo(
                        socketAddress,
                        socklen_t(socketAddress.pointee.sa_len),
                        &hostname,
                        socklen_t(hostname.count),
                        nil,
                        0,
                        NI_NUMERICHOST
                    )
                    address = String(cString: hostname)
                    break
                }
            }
        }
        return address
    }

    private func formValues(_ body: String) -> [String: String] {
        var values: [String: String] = [:]
        for field in body.split(separator: "&") {
            let pair = field.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let rawKey = pair.first else { continue }
            let rawValue = pair.count == 2 ? String(pair[1]) : ""
            let key = String(rawKey).replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? String(rawKey)
            let value = rawValue.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? rawValue
            values[key] = value
        }
        return values
    }

    private func constantTimeEqual(_ lhs: String, _ rhs: String) -> Bool {
        let left = Array(lhs.utf8)
        let right = Array(rhs.utf8)
        var difference = left.count ^ right.count
        let count = max(left.count, right.count)
        for index in 0..<count {
            let leftByte = index < left.count ? left[index] : 0
            let rightByte = index < right.count ? right[index] : 0
            difference |= Int(leftByte ^ rightByte)
        }
        return difference == 0
    }

    private func randomHex(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func escapeHTML(_ value: String) -> String {
        value.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }

    private func redirectResponse(to location: String, cookie: String? = nil, clearSession: Bool = false) -> String {
        var headers = ["Location": location]
        if let cookie {
            headers["Set-Cookie"] = cookie
        } else if clearSession {
            headers["Set-Cookie"] = "touchbridge_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        }
        return httpResponse(status: 303, html: "", headers: headers)
    }

    private func jsonResponse(status: Int, json: String) -> String {
        httpResponse(status: status, contentType: "application/json; charset=utf-8", body: json)
    }

    private func httpResponse(status: Int, body: String) -> String {
        httpResponse(status: status, html: "<html><body>\(escapeHTML(body))</body></html>")
    }

    private func httpResponse(status: Int, html: String, headers: [String: String] = [:]) -> String {
        httpResponse(status: status, contentType: "text/html; charset=utf-8", body: html, headers: headers)
    }

    private func httpResponse(
        status: Int,
        contentType: String,
        body: String,
        headers: [String: String] = [:]
    ) -> String {
        let statusText: String
        switch status {
        case 200: statusText = "OK"
        case 303: statusText = "See Other"
        case 400: statusText = "Bad Request"
        case 401: statusText = "Unauthorized"
        case 403: statusText = "Forbidden"
        case 404: statusText = "Not Found"
        case 410: statusText = "Gone"
        case 413: statusText = "Payload Too Large"
        default: statusText = "Error"
        }

        let bodyData = Data(body.utf8)
        var response = "HTTP/1.1 \(status) \(statusText)\r\n"
            + "Content-Type: \(contentType)\r\n"
            + "Content-Length: \(bodyData.count)\r\n"
            + "Connection: close\r\n"
            + "Cache-Control: no-store\r\n"
            + "X-Frame-Options: DENY\r\n"
            + "Referrer-Policy: no-referrer\r\n"
            + "Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'\r\n"
        for (name, value) in headers {
            response += "\(name): \(value)\r\n"
        }
        response += "\r\n\(body)"
        return response
    }
}

/// PAM auth handler that waits for a decision from the authenticated dashboard.
public final class WebCompanionAuthHandler: PAMAuthHandler, @unchecked Sendable {
    private let webCompanion: WebCompanion
    private let auditLog: AuditLog

    public init(
        webCompanion: WebCompanion,
        auditLog: AuditLog = AuditLog()
    ) {
        self.webCompanion = webCompanion
        self.auditLog = auditLog
    }

    public func authenticateFromPAM(
        user: String,
        service: String,
        pid: Int,
        timeout: TimeInterval
    ) async -> (success: Bool, reason: String?) {
        let startTime = Date()
        let approved = await webCompanion.requestAuthentication(
            user: user,
            service: service,
            timeout: timeout
        )
        let latencyMs = Int(Date().timeIntervalSince(startTime) * 1000)

        await auditLog.log(AuditEntry(
            sessionID: UUID().uuidString,
            surface: "pam_\(service)",
            requestingProcess: service,
            companionDevice: "WebCompanion",
            deviceID: "web",
            result: approved ? "VERIFIED" : "FAILED_BIOMETRIC",
            authType: "web_companion",
            latencyMs: latencyMs
        ))

        return approved ? (true, nil) : (false, "denied_via_web")
    }
}
