import Foundation
import Security
import UIKit

/// Hardware-backed Keychain storage for `hush` device identity and pinned `hush://relay` URIs.
public enum HushKeychain {
    private static let service = "org.hush.client"

    public static func saveSecret(account: String, data: Data) -> Bool {
        deleteSecret(account: account)
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData: data,
        ]
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }

    public static func loadSecret(account: String) -> Data? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else {
            return nil
        }
        return result as? Data
    }

    @discardableResult
    public static func deleteSecret(account: String) -> Bool {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}

/// Hosts protected call content inside an iOS secure-entry layer hidden from screenshots/recordings.
public final class HushSecureContainer: UIView {
    private let shieldField = UITextField()
    private var protectedLayer: UIView?

    public override init(frame: CGRect) {
        super.init(frame: frame)
        installShield()
    }

    public required init?(coder: NSCoder) {
        super.init(coder: coder)
        installShield()
    }

    private func installShield() {
        shieldField.isSecureTextEntry = true
        shieldField.isUserInteractionEnabled = false
        guard let canvas = shieldField.subviews.first else { return }
        canvas.subviews.forEach { $0.removeFromSuperview() }
        canvas.isUserInteractionEnabled = true
        canvas.frame = bounds
        canvas.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        addSubview(canvas)
        protectedLayer = canvas
    }

    public func embedProtectedView(_ child: UIView) {
        guard let target = protectedLayer ?? self as UIView? else { return }
        child.frame = target.bounds
        child.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        target.addSubview(child)
    }
}

/// Watches `UIScreen.capturedDidChangeNotification` to trigger in-call anti-capture warnings.
public final class HushCaptureMonitor {
    private var observer: NSObjectProtocol?
    private let onCaptureChange: (Bool) -> Void

    public init(onCaptureChange: @escaping (Bool) -> Void) {
        self.onCaptureChange = onCaptureChange
        updateState()
        observer = NotificationCenter.default.addObserver(
            forName: UIScreen.capturedDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.updateState()
        }
    }

    private func updateState() {
        let captured = UIScreen.main.isCaptured
        hush_ios_set_capture_state(captured)
        onCaptureChange(captured)
    }

    deinit {
        if let observer {
            NotificationCenter.default.removeObserver(observer)
        }
    }
}
