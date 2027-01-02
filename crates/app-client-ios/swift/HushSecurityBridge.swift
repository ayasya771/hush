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
        shieldField.frame = bounds
        shieldField.layoutIfNeeded()
        guard let canvas = shieldField.subviews.first else { return }
        canvas.subviews.forEach { $0.removeFromSuperview() }
        canvas.isUserInteractionEnabled = true
        canvas.frame = bounds
        canvas.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        addSubview(canvas)
        protectedLayer = canvas
    }

    public override func layoutSubviews() {
        super.layoutSubviews()
        protectedLayer?.frame = bounds
    }

    public func embedProtectedView(_ child: UIView) {
        if protectedLayer == nil {
            installShield()
        }
        let target = protectedLayer ?? self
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

    private func currentCapturedState() -> Bool {
        let screens = UIApplication.shared.connectedScenes
            .compactMap { ($0 as? UIWindowScene)?.screen }
        if !screens.isEmpty {
            return screens.contains { $0.isCaptured }
        }
        return UIScreen.main.isCaptured
    }

    private func updateState() {
        let captured = currentCapturedState()
        hush_ios_set_capture_state(captured)
        onCaptureChange(captured)
    }

    deinit {
        if let observer {
            NotificationCenter.default.removeObserver(observer)
        }
    }
}