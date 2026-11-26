package com.example
import java.security.*
import javax.crypto.*
import android.security.keystore.KeyProperties
// KeyPairGenerator.getInstance("RSA") commented out
class KeyStoreHelper {
    val url = "https://example.com/path" // a // in a string must not start a comment
    fun gen() {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val sig = Signature.getInstance("SHA256withECDSA")
        val c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        val ka = KeyAgreement.getInstance("XDH")
        val md = MessageDigest.getInstance("SHA-1")
        val mlkem = KeyPairGenerator.getInstance("ML-KEM")
        val pinner = okhttp3.CertificatePinner.Builder().build()
    }
}
