import Foundation
import Security
import NetworkExtension
import CryptoKit
import Darwin

// This helper accepts one bounded JSON request on stdin and returns one JSON
// response. No secret/private-key bytes are returned or passed as process args.
enum NativeFailure: Error { case rejected(String) }

func reject(_ message: String) throws -> Never { throw NativeFailure.rejected(message) }
func object(_ value: Any?, allowed: Set<String>, required: Set<String> = []) throws -> [String: Any] {
    guard let result = value as? [String: Any], Set(result.keys).isSubset(of: allowed),
          required.isSubset(of: Set(result.keys)) else { try reject("invalid_request_shape") }
    return result
}
func string(_ value: Any?, maximum: Int = 8192) throws -> String {
    guard let result = value as? String, !result.isEmpty, result.utf8.count <= maximum,
          !result.unicodeScalars.contains(where: { $0.value == 0 || $0.value == 10 || $0.value == 13 }) else { try reject("invalid_string") }
    return result
}
func textBlob(_ value: Any?, maximum: Int) throws -> String {
    guard let result = value as? String, !result.isEmpty, result.utf8.count <= maximum,
          !result.contains("\0") else { try reject("invalid_text_blob") }
    return result
}
func base64(_ value: Any?) throws -> Data {
    let text = try string(value, maximum: 1_500_000)
    guard let result = Data(base64Encoded: text), result.base64EncodedString() == text else { try reject("invalid_base64") }
    return result
}
func base64URL(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}
func sha256(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
func bytes(_ value: [UInt8]) -> Data { Data(value) }
func der(_ tag: UInt8, _ data: Data) -> Data {
    var length = data.count
    var encoded = Data()
    if length < 128 { encoded.append(UInt8(length)) }
    else {
        var parts: [UInt8] = []
        while length > 0 { parts.insert(UInt8(length & 255), at: 0); length >>= 8 }
        encoded.append(UInt8(0x80 | parts.count)); encoded.append(contentsOf: parts)
    }
    return Data([tag]) + encoded + data
}
func seq(_ data: Data) -> Data { der(0x30, data) }
let rsaAlgorithm = seq(bytes([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]))
let ecAlgorithm = seq(bytes([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
                              0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]))
let rsaSignatureAlgorithm = seq(bytes([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00]))
let ecSignatureAlgorithm = seq(bytes([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]))

func systemKeychain() throws -> SecKeychain {
    var system: SecKeychain?
    guard SecKeychainOpen("/Library/Keychains/System.keychain", &system) == errSecSuccess, let system else { try reject("system_keychain_unavailable") }
    return system
}
func requireSystemDefaultKeychain() throws {
    var current: SecKeychain?
    guard SecKeychainCopyDefault(&current) == errSecSuccess, let current else { try reject("default_keychain_unavailable") }
    var path = [CChar](repeating: 0, count: 4096)
    var length = UInt32(path.count)
    let status = path.withUnsafeMutableBufferPointer { buffer in
        SecKeychainGetPath(current, &length, buffer.baseAddress!)
    }
    guard status == errSecSuccess,
          String(cString: path) == "/Library/Keychains/System.keychain" else { try reject("system_default_keychain_required") }
}

func lookupKey(_ reference: String) throws -> SecKey {
    guard let tag = Data(base64Encoded: reference), tag.count <= 256,
          String(data: tag, encoding: .utf8)?.hasPrefix("com.hexmon.secure-transmission.device.") == true else { try reject("invalid_key_reference") }
    var item: CFTypeRef?
    let status = SecItemCopyMatching([kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag,
        kSecAttrKeyClass as String: kSecAttrKeyClassPrivate, kSecReturnRef as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
        kSecMatchSearchList as String: [try systemKeychain()]] as CFDictionary, &item)
    guard status == errSecSuccess, let item else { try reject("device_key_unavailable") }
    return item as! SecKey
}

func createEnrollment(_ payload: [String: Any]) throws -> [String: Any] {
    let request = try object(payload, allowed: ["deviceId", "deviceDnsName", "acceptanceMode"], required: ["deviceId", "deviceDnsName", "acceptanceMode"])
    let deviceID = try string(request["deviceId"], maximum: 36)
    guard UUID(uuidString: deviceID) != nil else { try reject("invalid_device_id") }
    let dnsName = try string(request["deviceDnsName"], maximum: 253)
    guard dnsName.range(of: "^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$", options: .regularExpression) != nil else { try reject("invalid_device_dns_name") }
    let tag = Data("com.hexmon.secure-transmission.device.\(deviceID).\(UUID().uuidString)".utf8)
    // A launchd daemon is outside a user login context. Apple's TN3137 says
    // Secure Enclave keys require the user data-protection keychain, which a
    // daemon cannot access. Do not silently call this a hardware-backed key.
    guard request["acceptanceMode"] as? Bool == true else { try reject("macos_user_hardware_key_agent_not_commissioned") }
    try requireSystemDefaultKeychain()
    let keychain = try systemKeychain()
    var error: Unmanaged<CFError>?
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
        kSecAttrKeySizeInBits as String: 2048,
        kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag, kSecAttrIsExtractable as String: false],
    ]
    let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error)
    var retainKey = false
    defer {
        if !retainKey {
            SecItemDelete([kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag,
                kSecMatchSearchList as String: [keychain]] as CFDictionary)
        }
    }
    guard let privateKey = key, let publicKey = SecKeyCopyPublicKey(privateKey),
          let publicBytes = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else { try reject("device_key_creation_failed") }
    let keyAttributes = SecKeyCopyAttributes(privateKey) as NSDictionary?
    guard keyAttributes?[kSecAttrIsExtractable] as? Bool == false else { try reject("exportable_device_key_rejected") }
    let isRSA = (keyAttributes?[kSecAttrKeyType] as? String) == (kSecAttrKeyTypeRSA as String)
    let publicSPKI = seq((isRSA ? rsaAlgorithm : ecAlgorithm) + der(0x03, Data([0]) + publicBytes))
    let subject = seq(der(0x31, seq(bytes([0x06, 0x03, 0x55, 0x04, 0x03]) + der(0x0c, Data(deviceID.utf8)))))
    let info = seq(bytes([0x02, 0x01, 0x00]) + subject + publicSPKI + bytes([0xa0, 0x00]))
    let algorithm: SecKeyAlgorithm = isRSA ? .rsaSignatureMessagePKCS1v15SHA256 : .ecdsaSignatureMessageX962SHA256
    guard SecKeyIsAlgorithmSupported(privateKey, .sign, algorithm),
          let signature = SecKeyCreateSignature(privateKey, algorithm, info as CFData, &error) as Data? else { try reject("csr_signing_failed") }
    let csr = seq(info + (isRSA ? rsaSignatureAlgorithm : ecSignatureAlgorithm) + der(0x03, Data([0]) + signature))
    retainKey = true
    return ["csrDer": base64URL(csr), "attestation": NSNull(), "keyReference": tag.base64EncodedString(),
            "hardwareBacked": false, "attested": false,
            "keyProtection": "acceptance-system-keychain-rsa-2048",
            "publicKeySpkiSha256": sha256(publicSPKI)]
}

func certificateFromPEM(_ pem: String) throws -> SecCertificate {
    let body = pem.replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
        .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
        .components(separatedBy: .whitespacesAndNewlines).joined()
    guard let data = Data(base64Encoded: body), let certificate = SecCertificateCreateWithData(nil, data as CFData) else { try reject("invalid_certificate") }
    return certificate
}
func certificatesFromPEM(_ pem: String, maximumCount: Int = 8) throws -> [SecCertificate] {
    let pattern = "-----BEGIN CERTIFICATE-----[\\s\\S]+?-----END CERTIFICATE-----"
    let regex = try NSRegularExpression(pattern: pattern)
    let range = NSRange(pem.startIndex..., in: pem)
    let result = try regex.matches(in: pem, range: range).map { match -> SecCertificate in
        guard let range = Range(match.range, in: pem) else { try reject("invalid_certificate_chain") }
        return try certificateFromPEM(String(pem[range]))
    }
    let remainder = regex.stringByReplacingMatches(in: pem, range: range, withTemplate: "")
    guard !result.isEmpty, result.count <= maximumCount,
          remainder.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { try reject("invalid_certificate_chain") }
    return result
}

func certificatePEM(_ certificate: SecCertificate) -> String {
    let encoded = (SecCertificateCopyData(certificate) as Data).base64EncodedString()
    var lines: [String] = []
    var start = encoded.startIndex
    while start < encoded.endIndex {
        let end = encoded.index(start, offsetBy: 64, limitedBy: encoded.endIndex) ?? encoded.endIndex
        lines.append(String(encoded[start..<end])); start = end
    }
    return "-----BEGIN CERTIFICATE-----\n" + lines.joined(separator: "\n") + "\n-----END CERTIFICATE-----\n"
}

// The portable caller pins the final root independently before installation.
// Anchoring a temporary validation here never creates a System trust setting.
// Compare the evaluated path byte-for-byte: no reordered, omitted, cached or
// extra issuer can silently substitute for the supplied enrollment chain.
func validateIdentityChain(_ leaf: SecCertificate, issuers: [SecCertificate]) throws -> [SecCertificate] {
    guard !issuers.isEmpty, issuers.count <= 8 else { try reject("invalid_certificate_chain") }
    let certificates = [leaf] + issuers
    let expected = certificates.map { SecCertificateCopyData($0) as Data }
    guard Set(expected).count == expected.count else { try reject("duplicate_certificate_chain_item") }
    var trust: SecTrust?
    guard SecTrustCreateWithCertificates(certificates as CFArray, SecPolicyCreateSSL(false, nil), &trust) == errSecSuccess,
          let trust else { try reject("certificate_trust_unavailable") }
    guard SecTrustSetAnchorCertificates(trust, [issuers.last!] as CFArray) == errSecSuccess,
          SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
          SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess else { try reject("certificate_trust_unavailable") }
    var trustError: CFError?
    guard SecTrustEvaluateWithError(trust, &trustError),
          let evaluated = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
          evaluated.map({ SecCertificateCopyData($0) as Data }) == expected else { try reject("certificate_chain_rejected") }
    return Array(issuers.dropLast()) // Never send or add the pinned root as an intermediate.
}

func addPublicCertificate(_ certificate: SecCertificate) throws {
    let keychain = try systemKeychain()
    let data = SecCertificateCopyData(certificate) as Data
    let added = SecItemAdd([kSecClass as String: kSecClassCertificate, kSecValueRef as String: certificate,
        kSecAttrLabel as String: "SecureTransmission.\(sha256(data))", kSecUseKeychain as String: keychain] as CFDictionary, nil)
    if added == errSecSuccess { return }
    guard added == errSecDuplicateItem else { try reject("certificate_install_failed") }
    // A duplicate issuer/serial is safe only if its complete DER is identical.
    // This accepts a preprovisioned exact public certificate, including one
    // carrying an administrator's label, while rejecting conflicting bytes.
    var error: Unmanaged<CFError>?
    guard let issuer = SecCertificateCopyNormalizedIssuerSequence(certificate),
          let serial = SecCertificateCopySerialNumberData(certificate, &error) else { try reject("certificate_install_conflict") }
    var existing: CFTypeRef?
    let found = SecItemCopyMatching([kSecClass as String: kSecClassCertificate,
        kSecAttrIssuer as String: issuer, kSecAttrSerialNumber as String: serial,
        kSecMatchSearchList as String: [keychain], kSecReturnRef as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne] as CFDictionary, &existing)
    guard found == errSecSuccess, let existing, CFGetTypeID(existing) == SecCertificateGetTypeID(),
          (SecCertificateCopyData(existing as! SecCertificate) as Data) == data else { try reject("certificate_install_conflict") }
}

func installCertificate(_ payload: [String: Any]) throws -> [String: Any] {
    let request = try object(payload, allowed: ["certificate_pem", "chain_pem", "keyReference", "ikeIdentity", "certificateThumbprintSha256"],
                             required: ["certificate_pem", "chain_pem", "keyReference"])
    let keyReference = try string(request["keyReference"])
    let key = try lookupKey(keyReference)
    guard let publicKey = SecKeyCopyPublicKey(key) else { try reject("device_public_key_unavailable") }
    let leaf = try certificateFromPEM(try textBlob(request["certificate_pem"], maximum: 32768))
    let issuers = try certificatesFromPEM(try textBlob(request["chain_pem"], maximum: 262144))
    guard let certificateKey = SecCertificateCopyKey(leaf) else { try reject("certificate_key_unavailable") }
    var error: Unmanaged<CFError>?
    guard let expected = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?,
          let actual = SecKeyCopyExternalRepresentation(certificateKey, &error) as Data?, expected == actual else { try reject("certificate_key_mismatch") }
    let certificateDER = SecCertificateCopyData(leaf) as Data
    let thumbprint = sha256(certificateDER)
    if let expectedThumbprint = request["certificateThumbprintSha256"] as? String, thumbprint != expectedThumbprint { try reject("certificate_thumbprint_mismatch") }
    guard let ikeIdentity = SecCertificateCopySubjectSummary(leaf) as String?,
          ikeIdentity.range(of: "^st-[a-f0-9]{32}-[a-z2-7]{26}$", options: .regularExpression) != nil else { try reject("certificate_identity_invalid") }
    if let expectedIdentity = request["ikeIdentity"] as? String, expectedIdentity != ikeIdentity { try reject("certificate_identity_mismatch") }
    let intermediates = try validateIdentityChain(leaf, issuers: issuers)
    // Make the validated public intermediates available to the native IKE
    // chain builder. No root certificate or trust setting is installed here.
    // Each add is exact/idempotent so interrupted installation can resume.
    for certificate in intermediates + [leaf] { try addPublicCertificate(certificate) }
    var identity: SecIdentity?
    guard SecIdentityCreateWithCertificate(try systemKeychain(), leaf, &identity) == errSecSuccess, let identity else { try reject("keychain_identity_unavailable") }
    var persistent: CFTypeRef?
    let status = SecItemCopyMatching([kSecClass as String: kSecClassIdentity, kSecValueRef as String: identity,
        kSecReturnPersistentRef as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
        kSecMatchSearchList as String: [try systemKeychain()]] as CFDictionary, &persistent)
    guard status == errSecSuccess, let persistent = persistent as? Data else { try reject("identity_reference_unavailable") }
    return ["identityReference": persistent.base64EncodedString(), "certificateThumbprintSha256": thumbprint,
            "ikeIdentity": ikeIdentity, "attested": false,
            "certificateChainPem": ([leaf] + issuers).map { certificatePEM($0) }.joined(separator: "\n")]
}

func lookupIdentity(_ reference: String) throws -> SecIdentity {
    let persistent = try base64(reference)
    var result: CFTypeRef?
    let status = SecItemCopyMatching([kSecValuePersistentRef as String: persistent, kSecReturnRef as String: true,
        kSecMatchSearchList as String: [try systemKeychain()]] as CFDictionary, &result)
    guard status == errSecSuccess, let result, CFGetTypeID(result) == SecIdentityGetTypeID() else { try reject("client_identity_unavailable") }
    return result as! SecIdentity
}

func loadManager() async throws -> NEVPNManager {
    let manager = NEVPNManager.shared()
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        manager.loadFromPreferences { error in
            if error != nil { continuation.resume(throwing: NativeFailure.rejected("vpn_preferences_load_failed")) } else { continuation.resume() }
        }
    }
    return manager
}
func vpnStatus(_ manager: NEVPNManager) -> [String: Any] {
    let connection = manager.connection
    let status: String
    switch connection.status {
    case .invalid: status = "invalid"
    case .disconnected: status = "disconnected"
    case .connecting: status = "connecting"
    case .connected: status = "connected"
    case .reasserting: status = "reasserting"
    case .disconnecting: status = "disconnecting"
    @unknown default: status = "unknown"
    }
    let configuration = manager.protocolConfiguration as? NEVPNProtocolIKEv2
    return ["connected": connection.status == .connected, "status": status,
            "gatewayAddress": configuration?.serverAddress ?? "", "ikeIdentity": configuration?.localIdentifier ?? ""]
}
func configureVPN(_ payload: [String: Any]) async throws -> [String: Any] {
    let request = try object(payload, allowed: ["gatewayAddress", "remoteIdentity", "ikeIdentity", "identityReference", "certificateThumbprintSha256", "label", "requireRevocation"],
        required: ["gatewayAddress", "remoteIdentity", "ikeIdentity", "identityReference", "certificateThumbprintSha256", "label"])
    let identity = try lookupIdentity(try string(request["identityReference"]))
    var certificate: SecCertificate?
    guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate,
        sha256(SecCertificateCopyData(certificate) as Data) == (try string(request["certificateThumbprintSha256"])) else { try reject("vpn_identity_mismatch") }
    let manager = try await loadManager()
    let configuration = NEVPNProtocolIKEv2()
    configuration.serverAddress = try string(request["gatewayAddress"], maximum: 15)
    configuration.remoteIdentifier = try string(request["remoteIdentity"], maximum: 253)
    configuration.localIdentifier = try string(request["ikeIdentity"], maximum: 99)
    configuration.authenticationMethod = .certificate
    configuration.useExtendedAuthentication = false
    configuration.identityReference = try base64(request["identityReference"])
    let publicKey = SecCertificateCopyKey(certificate)
    let attrs = publicKey.flatMap { SecKeyCopyAttributes($0) as NSDictionary? }
    configuration.certificateType = (attrs?[kSecAttrKeyType] as? String) == (kSecAttrKeyTypeRSA as String) ? .RSA : .ECDSA256
    // Only negotiated protected routes enter IKE. PF still denies other output
    // except exact control/bootstrap peers, so this is not a permissive split.
    configuration.includeAllNetworks = false
    configuration.excludeLocalNetworks = false
    configuration.enforceRoutes = true
    configuration.disconnectOnSleep = false
    configuration.disableMOBIKE = true
    configuration.disableRedirect = true
    configuration.enableRevocationCheck = request["requireRevocation"] as? Bool != false
    configuration.strictRevocationCheck = request["requireRevocation"] as? Bool != false
    configuration.enablePFS = true
    configuration.deadPeerDetectionRate = .high
    configuration.ikeSecurityAssociationParameters.encryptionAlgorithm = .algorithmAES256
    configuration.ikeSecurityAssociationParameters.integrityAlgorithm = .SHA384
    configuration.ikeSecurityAssociationParameters.diffieHellmanGroup = .group20
    configuration.ikeSecurityAssociationParameters.lifetimeMinutes = 480
    configuration.childSecurityAssociationParameters.encryptionAlgorithm = .algorithmAES256GCM
    configuration.childSecurityAssociationParameters.integrityAlgorithm = .SHA384
    configuration.childSecurityAssociationParameters.diffieHellmanGroup = .group20
    configuration.childSecurityAssociationParameters.lifetimeMinutes = 60
    manager.protocolConfiguration = configuration
    manager.localizedDescription = try string(request["label"], maximum: 128)
    manager.isEnabled = true
    manager.isOnDemandEnabled = false // Broker assertion MUST precede each connection attempt.
    manager.onDemandRules = []
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        manager.saveToPreferences { error in
            if error != nil { continuation.resume(throwing: NativeFailure.rejected("vpn_preferences_save_failed")) } else { continuation.resume() }
        }
    }
    return vpnStatus(try await loadManager())
}

final class PinnedHTTPS: NSObject, URLSessionDataDelegate {
    let anchors: [SecCertificate]
    let identity: SecIdentity?
    let intermediateCertificates: [SecCertificate]
    let host: String
    let requireRevocation: Bool
    var data = Data()
    var response: HTTPURLResponse?
    var failure: Error?
    let completed = DispatchSemaphore(value: 0)
    init(anchors: [SecCertificate], identity: SecIdentity?, intermediateCertificates: [SecCertificate], host: String, requireRevocation: Bool) {
        self.anchors = anchors; self.identity = identity; self.host = host; self.requireRevocation = requireRevocation
        self.intermediateCertificates = intermediateCertificates
    }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              challenge.protectionSpace.host == host, let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil); return
        }
        var policies = [SecPolicyCreateSSL(true, host as CFString)]
        if requireRevocation {
            guard let revocation = SecPolicyCreateRevocation(kSecRevocationOCSPMethod | kSecRevocationRequirePositiveResponse) else {
                completionHandler(.cancelAuthenticationChallenge, nil); return
            }
            policies.append(revocation)
        }
        SecTrustSetPolicies(trust, policies as CFArray)
        SecTrustSetAnchorCertificates(trust, anchors as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var error: CFError?
        if SecTrustEvaluateWithError(trust, &error) { completionHandler(.useCredential, URLCredential(trust: trust)) }
        else { completionHandler(.cancelAuthenticationChallenge, nil) }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.host == host else { completionHandler(.cancelAuthenticationChallenge, nil); return }
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodClientCertificate, let identity {
            completionHandler(.useCredential, URLCredential(identity: identity,
                certificates: intermediateCertificates.isEmpty ? nil : intermediateCertificates, persistence: .forSession))
        } else if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust {
            self.urlSession(session, didReceive: challenge, completionHandler: completionHandler)
        } else { completionHandler(.cancelAuthenticationChallenge, nil) }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let response = response as? HTTPURLResponse, response.expectedContentLength <= 2_097_152 else {
            failure = NativeFailure.rejected("http_response_too_large"); completionHandler(.cancel); return
        }
        self.response = response; completionHandler(.allow)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard self.data.count + data.count <= 2_097_152 else {
            failure = NativeFailure.rejected("http_response_too_large"); dataTask.cancel(); return
        }
        self.data.append(data)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if failure == nil { failure = error }; completed.signal()
    }
}

func http(_ payload: [String: Any]) throws -> [String: Any] {
    let request = try object(payload, allowed: ["url", "method", "headers", "body", "clientCertificate", "identityReference", "certificateChainPem", "caCertificatePem", "requireRevocation", "timeoutMs"],
                             required: ["url", "method", "headers", "clientCertificate", "caCertificatePem"])
    guard let url = URL(string: try string(request["url"], maximum: 8192)), url.scheme == "https",
          let host = url.host, url.user == nil, url.password == nil else { try reject("https_required") }
    let method = try string(request["method"], maximum: 6)
    guard ["GET", "POST", "PUT", "DELETE"].contains(method),
          let headers = request["headers"] as? [String: String], headers.count <= 32 else { try reject("invalid_http_request") }
    let anchors = try certificatesFromPEM(try textBlob(request["caCertificatePem"], maximum: 262144))
    guard let timeoutMs = request["timeoutMs"] as? Int, (1000...10000).contains(timeoutMs) else { try reject("invalid_http_deadline") }
    let timeoutSeconds = Double(timeoutMs) / 1000.0
    let useIdentity = request["clientCertificate"] as? Bool == true
    let identity: SecIdentity?
    let intermediateCertificates: [SecCertificate]
    if useIdentity {
        let loadedIdentity = try lookupIdentity(try string(request["identityReference"]))
        var leaf: SecCertificate?
        guard SecIdentityCopyCertificate(loadedIdentity, &leaf) == errSecSuccess, let leaf else { try reject("client_identity_unavailable") }
        let supplied = try certificatesFromPEM(try textBlob(request["certificateChainPem"], maximum: 294912), maximumCount: 9)
        guard supplied.count >= 2,
              (SecCertificateCopyData(supplied[0]) as Data) == (SecCertificateCopyData(leaf) as Data) else { try reject("client_chain_identity_mismatch") }
        intermediateCertificates = try validateIdentityChain(leaf, issuers: Array(supplied.dropFirst()))
        identity = loadedIdentity
    } else { identity = nil; intermediateCertificates = [] }
    let delegate = PinnedHTTPS(anchors: anchors, identity: identity, intermediateCertificates: intermediateCertificates, host: host,
        requireRevocation: request["requireRevocation"] as? Bool != false)
    let configuration = URLSessionConfiguration.ephemeral
    configuration.httpCookieStorage = nil
    configuration.httpShouldSetCookies = false
    configuration.urlCache = nil
    configuration.timeoutIntervalForRequest = timeoutSeconds
    configuration.timeoutIntervalForResource = timeoutSeconds
    configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
    let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    var nativeRequest = URLRequest(url: url)
    nativeRequest.httpMethod = method
    for (name, value) in headers {
        guard name.range(of: "^[A-Za-z0-9-]{1,64}$", options: .regularExpression) != nil,
              !["host", "connection", "content-length", "transfer-encoding", "proxy-authorization"].contains(name.lowercased()),
              !value.contains("\r"), !value.contains("\n"), value.utf8.count <= 16384 else { try reject("invalid_http_header") }
        nativeRequest.setValue(value, forHTTPHeaderField: name)
    }
    if let body = request["body"], !(body is NSNull) {
        let data: Data
        if let text = body as? String { data = Data(text.utf8) }
        else { data = try JSONSerialization.data(withJSONObject: body, options: [.fragmentsAllowed]) }
        guard data.count <= 1_048_576 else { try reject("http_body_too_large") }
        nativeRequest.httpBody = data
        if nativeRequest.value(forHTTPHeaderField: "Content-Type") == nil {
            nativeRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
    }
    session.dataTask(with: nativeRequest).resume()
    guard delegate.completed.wait(timeout: .now() + timeoutSeconds + 0.25) == .success else { try reject("http_request_timeout") }
    if let failure = delegate.failure {
        let nativeError = failure as NSError
        if nativeError.domain == NSURLErrorDomain && nativeError.code == NSURLErrorTimedOut { try reject("http_request_timeout") }
    }
    guard delegate.failure == nil, let response = delegate.response else { try reject("http_request_failed") }
    var responseHeaders: [String: String] = [:]
    for (name, value) in response.allHeaderFields { responseHeaders[String(describing: name).lowercased()] = String(describing: value) }
    // Preserve server bytes for the portable client's duplicate-key-rejecting
    // JSON parser. JSONSerialization here would erase duplicate object keys.
    guard let body = String(data: delegate.data, encoding: .utf8) else { try reject("http_response_invalid_utf8") }
    return ["status": response.statusCode, "headers": responseHeaders, "body": body]
}

func systemString(_ name: String) -> String {
    var size = 0
    guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return "unknown" }
    var storage = [CChar](repeating: 0, count: size)
    guard sysctlbyname(name, &storage, &size, nil, 0) == 0 else { return "unknown" }
    return String(cString: storage)
}

@main struct SecureTransmissionMac {
    static func main() async {
        do {
            guard geteuid() == 0 else { try reject("root_service_required") }
            guard ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 14 else { try reject("unsupported_macos_version") }
            var input = Data()
            while let chunk = try FileHandle.standardInput.read(upToCount: 65536), !chunk.isEmpty {
                input.append(chunk)
                guard input.count <= 1_572_864 else { try reject("request_too_large") }
            }
            let value = try JSONSerialization.jsonObject(with: input)
            let request = try object(value, allowed: ["operation", "payload"], required: ["operation", "payload"])
            let operation = try string(request["operation"], maximum: 32)
            guard let payload = request["payload"] as? [String: Any] else { try reject("invalid_payload") }
            let result: [String: Any]
            switch operation {
            case "inspect":
                _ = try object(payload, allowed: [])
                let version = ProcessInfo.processInfo.operatingSystemVersion
                result = ["platform": "macos", "os": ["version": "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)",
                    "build": systemString("kern.osversion"), "architecture": systemString("hw.machine").contains("arm") ? "arm64" : "x64"],
                    "tpmPresent": false, "secureBootEnabled": false, "hardwareAttestationAvailable": false]
            case "create-enrollment": result = try createEnrollment(payload)
            case "install-certificate": result = try installCertificate(payload)
            case "http": result = try http(payload)
            case "configure-vpn": result = try await configureVPN(payload)
            case "start-vpn":
                _ = try object(payload, allowed: [])
                let manager = try await loadManager()
                guard manager.isEnabled, manager.protocolConfiguration is NEVPNProtocolIKEv2 else { try reject("vpn_not_commissioned") }
                do { try manager.connection.startVPNTunnel() }
                catch { try reject("vpn_start_failed") }
                result = vpnStatus(manager)
            case "vpn-status":
                _ = try object(payload, allowed: [])
                result = vpnStatus(try await loadManager())
            case "stop-vpn":
                _ = try object(payload, allowed: [])
                let manager = try await loadManager(); manager.connection.stopVPNTunnel()
                result = vpnStatus(manager)
            default: try reject("unsupported_operation")
            }
            let output = try JSONSerialization.data(withJSONObject: ["ok": true, "result": result], options: [.sortedKeys])
            FileHandle.standardOutput.write(output + Data([10]))
        } catch {
            // Do not return framework diagnostics, bearer values, body fragments,
            // certificate material, keychain references or server error bodies.
            var code = "native_operation_rejected"
            if case NativeFailure.rejected(let reason) = error,
               reason.range(of: "^[a-z0-9_]{1,80}$", options: .regularExpression) != nil { code = reason }
            FileHandle.standardOutput.write(Data("{\"ok\":false,\"error\":\"\(code)\"}\n".utf8))
            exit(1)
        }
    }
}
