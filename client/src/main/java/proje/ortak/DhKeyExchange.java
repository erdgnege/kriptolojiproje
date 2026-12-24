package proje.ortak;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.KeyAgreement;
import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.DHParameterSpec;
import org.bouncycastle.crypto.agreement.DHStandardGroups;
import org.bouncycastle.jcajce.spec.DHDomainParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Diffie-Hellman (RFC 7919 ffdhe2048 grubu) ile AES-128 oturum anahtarı (Mert).
 * İki taraf açık anahtarlarını değiş tokuş eder, ortak sırrı hesaplar;
 * AES anahtarı = SHA-256(ortak sır) değerinin ilk 16 baytı.
 */
public final class DhKeyExchange implements KeyExchange {
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;
    private static final int AES_KEY_BYTES = 16;
    /** Sabit, standart 2048 bitlik grup: her bağlantıda parametre üretme maliyeti olmaz. */
    private static final DHDomainParameterSpec GROUP =
            new DHDomainParameterSpec(DHStandardGroups.rfc7919_ffdhe2048);

    static {
        // Sınıf tek başına kullanılsa da BC sağlayıcısı bir kez kaydedilir
        if (Security.getProvider(BC) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Override
    public KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", BC);
        kpg.initialize(GROUP);
        return kpg.generateKeyPair();
    }

    @Override
    public ClientResult clientExchange(byte[] serverPublicKey) throws GeneralSecurityException {
        PublicKey serverPub = decode(serverPublicKey);
        KeyPair clientKeys = generateKeyPair(); // aynı ffdhe2048 parametreleri
        byte[] aesKey = deriveKey(clientKeys.getPrivate(), serverPub);
        return new ClientResult(clientKeys.getPublic().getEncoded(), aesKey);
    }

    @Override
    public byte[] serverFinish(KeyPair serverKeys, byte[] clientMessage) throws GeneralSecurityException {
        return deriveKey(serverKeys.getPrivate(), decode(clientMessage));
    }

    /** X.509 baytlarını DH açık anahtarına çevirir ve grubun beklenen grup olduğunu doğrular. */
    private static PublicKey decode(byte[] x509) throws GeneralSecurityException {
        PublicKey pub = KeyFactory.getInstance("DH", BC).generatePublic(new X509EncodedKeySpec(x509));
        DHParameterSpec p = ((DHPublicKey) pub).getParams();
        if (!sameGroup(p.getP(), p.getG())) {
            throw new InvalidKeyException("Karşı taraf beklenmeyen bir DH grubu kullanıyor");
        }
        return pub;
    }

    private static boolean sameGroup(BigInteger p, BigInteger g) {
        return GROUP.getP().equals(p) && GROUP.getG().equals(g);
    }

    private static byte[] deriveKey(PrivateKey own, PublicKey other) throws GeneralSecurityException {
        KeyAgreement ka = KeyAgreement.getInstance("DH", BC);
        ka.init(own);
        ka.doPhase(other, true);
        byte[] secret = ka.generateSecret();
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(secret);
        Arrays.fill(secret, (byte) 0);
        return Arrays.copyOf(digest, AES_KEY_BYTES);
    }
}
