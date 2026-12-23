package proje.ortak;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Kütüphaneli AES-128-GCM (Mert). Şifreli dizi: IV (12 bayt) + şifreli metin + etiket (16 bayt). */
public final class AesGcm {
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_BYTES = 16;
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int TAG_BYTES = TAG_BITS / 8;
    private static final SecureRandom RANDOM = new SecureRandom();

    private AesGcm() {}

    public static byte[] encrypt(byte[] key, byte[] plain) throws GeneralSecurityException {
        checkKey(key);
        if (plain == null) {
            throw new IllegalArgumentException("Düz metin null olamaz");
        }
        // Aynı anahtarla IV asla tekrar etmemeli: her çağrıda yeni rastgele IV
        byte[] iv = new byte[IV_BYTES];
        RANDOM.nextBytes(iv);
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));
        byte[] body = cipher.doFinal(plain); // şifreli metin + 16 baytlık etiket
        return ByteBuffer.allocate(IV_BYTES + body.length).put(iv).put(body).array();
    }

    public static byte[] decrypt(byte[] key, byte[] data) throws GeneralSecurityException {
        checkKey(key);
        if (data == null || data.length < IV_BYTES + TAG_BYTES) {
            throw new GeneralSecurityException("Şifreli veri çok kısa");
        }
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(TAG_BITS, data, 0, IV_BYTES));
        // Etiket tutmazsa AEADBadTagException fırlatılır; bozuk veri hiç döndürülmez
        return cipher.doFinal(data, IV_BYTES, data.length - IV_BYTES);
    }

    private static void checkKey(byte[] key) {
        if (key == null || key.length != KEY_BYTES) {
            throw new IllegalArgumentException("AES-128 anahtarı 16 bayt olmalı");
        }
    }
}
