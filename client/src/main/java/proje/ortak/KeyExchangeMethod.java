package proje.ortak;

/** Kullanıcının seçebildiği anahtar yöntemleri (Mert). */
public enum KeyExchangeMethod {
    RSA, DH, ECDH, KYBER;

    public KeyExchange create() {
        throw new UnsupportedOperationException("Mert yazacak: " + this);
    }
}
