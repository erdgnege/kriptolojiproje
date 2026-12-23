package proje.ortak;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * RSA-2048 ile AES-128 oturum anahtarı taşıma (Mert).
 * İstemci rastgele 16 baytlık anahtar üretir, sunucunun açık anahtarıyla RSA-OAEP ile şifreler;
 * sunucu kendi gizli anahtarıyla çözer. Ölçümlerin adil olması için tüm çağrılar BC sağlayıcısıyla yapılır.
 */
public final class RsaKeyExchange implements KeyExchange {
    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final int AES_KEY_BYTES = 16;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    static {
        // Sınıf tek başına kullanılsa da BC sağlayıcısı bir kez kaydedilir
        if (Security.getProvider(BC) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /** Her iki tarafta da aynı OAEP ayarı: SHA-256 özet + MGF1(SHA-256). Varsayılan MGF1(SHA-1)'e düşmesin. */
    private static OAEPParameterSpec oaep() {
        return new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT);
    }

    @Override
    public KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", BC);
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    @Override
    public ClientResult clientExchange(byte[] serverPublicKey) throws GeneralSecurityException {
        PublicKey pub = KeyFactory.getInstance("RSA", BC)
                .generatePublic(new X509EncodedKeySpec(serverPublicKey));
        byte[] aesKey = new byte[AES_KEY_BYTES];
        RANDOM.nextBytes(aesKey);
        Cipher cipher = Cipher.getInstance(TRANSFORMATION, BC);
        cipher.init(Cipher.ENCRYPT_MODE, pub, oaep());
        return new ClientResult(cipher.doFinal(aesKey), aesKey);
    }

    @Override
    public byte[] serverFinish(KeyPair serverKeys, byte[] clientMessage) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION, BC);
        cipher.init(Cipher.DECRYPT_MODE, serverKeys.getPrivate(), oaep());
        byte[] aesKey = cipher.doFinal(clientMessage);
        if (aesKey.length != AES_KEY_BYTES) {
            throw new GeneralSecurityException("Beklenmeyen AES anahtar uzunluğu: " + aesKey.length);
        }
        return aesKey;
    }
}
