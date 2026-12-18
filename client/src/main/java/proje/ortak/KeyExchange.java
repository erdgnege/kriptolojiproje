package proje.ortak;

import java.security.GeneralSecurityException;
import java.security.KeyPair;

/** Dört anahtar yönteminin ortak arayüzü (Mert). */
public interface KeyExchange {
    /** Sunucu: anahtar çifti üretir. */
    KeyPair generateKeyPair() throws GeneralSecurityException;

    /** İstemci: sunucunun açık anahtarıyla (X.509 kodlu) cevabını ve AES anahtarını üretir. */
    ClientResult clientExchange(byte[] serverPublicKey) throws GeneralSecurityException;

    /** Sunucu: istemcinin cevabından aynı AES anahtarını (16 bayt) bulur. */
    byte[] serverFinish(KeyPair serverKeys, byte[] clientMessage) throws GeneralSecurityException;

    record ClientResult(byte[] message, byte[] aesKey) {}
}
