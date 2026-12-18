package proje.ortak;

import java.security.GeneralSecurityException;

/** Kütüphaneli AES-128-GCM (Mert). Şifreli dizi: IV (12 bayt) + şifreli metin + etiket (16 bayt). */
public final class AesGcm {
    private AesGcm() {}

    public static byte[] encrypt(byte[] key, byte[] plain) throws GeneralSecurityException {
        throw new UnsupportedOperationException("Mert yazacak");
    }

    public static byte[] decrypt(byte[] key, byte[] data) throws GeneralSecurityException {
        throw new UnsupportedOperationException("Mert yazacak");
    }
}
