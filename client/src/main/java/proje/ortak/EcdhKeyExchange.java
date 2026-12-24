package proje.ortak;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.KeyAgreement;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Eliptik eğri Diffie-Hellman (secp256r1 / P-256) ile AES-128 oturum anahtarı (Mert).
 * AES anahtarı = SHA-256(ortak sır) değerinin ilk 16 baytı.
 */
public final class EcdhKeyExchange implements KeyExchange {
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;
    private static final String CURVE = "secp256r1";
    private static final int AES_KEY_BYTES = 16;

    static {
        // Sınıf tek başına kullanılsa da BC sağlayıcısı bir kez kaydedilir
        if (Security.getProvider(BC) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Override
    public KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", BC);
        kpg.initialize(new ECGenParameterSpec(CURVE));
        return kpg.generateKeyPair();
    }

    @Override
    public ClientResult clientExchange(byte[] serverPublicKey) throws GeneralSecurityException {
        PublicKey serverPub = decode(serverPublicKey);
        KeyPair clientKeys = generateKeyPair();
        byte[] aesKey = deriveKey(clientKeys.getPrivate(), serverPub);
        return new ClientResult(clientKeys.getPublic().getEncoded(), aesKey);
    }

    @Override
    public byte[] serverFinish(KeyPair serverKeys, byte[] clientMessage) throws GeneralSecurityException {
        return deriveKey(serverKeys.getPrivate(), decode(clientMessage));
    }

    private static PublicKey decode(byte[] x509) throws GeneralSecurityException {
        return KeyFactory.getInstance("EC", BC).generatePublic(new X509EncodedKeySpec(x509));
    }

    private static byte[] deriveKey(PrivateKey own, PublicKey other) throws GeneralSecurityException {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH", BC);
        ka.init(own);
        ka.doPhase(other, true);
        byte[] secret = ka.generateSecret();
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(secret);
        Arrays.fill(secret, (byte) 0);
        return Arrays.copyOf(digest, AES_KEY_BYTES);
    }
}
