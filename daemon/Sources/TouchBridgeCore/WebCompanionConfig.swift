import Foundation

/// Login configuration for the Web Companion dashboard.
/// Stored at `~/Library/Application Support/TouchBridge/web-config.json`.
public struct WebCompanionConfig: Codable, Sendable {
    public let username: String
    public let password: String
    public let sessionTimeoutSeconds: TimeInterval

    public init(username: String, password: String, sessionTimeoutSeconds: TimeInterval = 3600) {
        self.username = username
        self.password = password
        self.sessionTimeoutSeconds = sessionTimeoutSeconds
    }

    public struct LoadResult: Sendable {
        public let config: WebCompanionConfig
        public let path: String
        public let created: Bool
    }

    public static func loadOrCreate(path explicitPath: String? = nil) throws -> LoadResult {
        let path = explicitPath ?? defaultPath
        let fileManager = FileManager.default

        if fileManager.fileExists(atPath: path) {
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            let config = try JSONDecoder().decode(WebCompanionConfig.self, from: data)
            try config.validate()
            try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
            return LoadResult(config: config, path: path, created: false)
        }

        let directory = (path as NSString).deletingLastPathComponent
        try fileManager.createDirectory(
            atPath: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        let config = WebCompanionConfig(
            username: NSUserName(),
            password: randomHex(byteCount: 16)
        )
        var data = try JSONEncoder.prettyPrinted.encode(config)
        data.append(0x0A)

        guard fileManager.createFile(
            atPath: path,
            contents: data,
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw WebCompanionConfigError.cannotCreate(path)
        }

        return LoadResult(config: config, path: path, created: true)
    }

    public static var defaultPath: String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/Library/Application Support/TouchBridge/web-config.json"
    }

    private func validate() throws {
        guard !username.isEmpty else { throw WebCompanionConfigError.emptyUsername }
        guard !password.isEmpty else { throw WebCompanionConfigError.emptyPassword }
        guard sessionTimeoutSeconds > 0 else {
            throw WebCompanionConfigError.invalidSessionTimeout
        }
    }

    private static func randomHex(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}

private extension JSONEncoder {
    static var prettyPrinted: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return encoder
    }
}

public enum WebCompanionConfigError: LocalizedError, Sendable {
    case cannotCreate(String)
    case emptyUsername
    case emptyPassword
    case invalidSessionTimeout

    public var errorDescription: String? {
        switch self {
        case .cannotCreate(let path):
            return "Could not create Web Companion config at \(path)"
        case .emptyUsername:
            return "Web Companion username must not be empty"
        case .emptyPassword:
            return "Web Companion password must not be empty"
        case .invalidSessionTimeout:
            return "Web Companion sessionTimeoutSeconds must be greater than zero"
        }
    }
}
