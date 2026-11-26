import CryptoKit
import Security

struct Keys {
    // P256.Signing in a comment
    let sig = try SecureEnclave.P256.Signing.PrivateKey()
    let ka = Curve25519.KeyAgreement.PrivateKey()
    let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA]
    func sign(_ k: SecKey, _ d: CFData) { SecKeyCreateSignature(k, .rsaSignatureMessagePKCS1v15SHA256, d, nil) }
    let pq = try SecureEnclave.MLDSA65.PrivateKey()
    let kem = MLKEM768.PrivateKey()
    let weak = Insecure.MD5.hash(data: Data())
}
