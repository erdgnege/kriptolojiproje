package proje.ortak;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Kyber (ML-KEM-768) ile AES-128 oturum anahtarı paylaşımı (Mert).
 * Sunucu anahtar çifti üretir, istemci açık anahtarla bir kapsül (encapsulation) oluşturur,
 * sunucu kapsülü kendi gizli anahtarıyla açar. İki taraf aynı 16 baytlık anahtara ulaşır.
 */
public final class KyberKeyExchange implements KeyExchange {
    private static final String ALG = "ML-KEM";
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    static {
        // Sınıf doğrudan new ile kullanılsa da BC sağlayıcısı bir kez kaydedilir
        if (Security.getProvider(BC) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Override
    public KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(ALG, BC);
        kpg.initialize(MLKEMParameterSpec.ml_kem_768);
        return kpg.generateKeyPair();
    }

    @Override
    public ClientResult clientExchange(byte[] serverPublicKey) throws GeneralSecurityException {
        PublicKey pub = KeyFactory.getInstance(ALG, BC)
                .generatePublic(new X509EncodedKeySpec(serverPublicKey));
        KeyGenerator kg = KeyGenerator.getInstance(ALG, BC);
        kg.init(new KEMGenerateSpec(pub, "AES", 128));
        SecretKeyWithEncapsulation sk = (SecretKeyWithEncapsulation) kg.generateKey();
        return new ClientResult(sk.getEncapsulation(), sk.getEncoded());
    }

    @Override
    public byte[] serverFinish(KeyPair serverKeys, byte[] clientMessage) throws GeneralSecurityException {
        KeyGenerator kg = KeyGenerator.getInstance(ALG, BC);
        kg.init(new KEMExtractSpec(serverKeys.getPrivate(), clientMessage, "AES", 128));
        SecretKey sk = kg.generateKey();
        return sk.getEncoded();
    }
}
