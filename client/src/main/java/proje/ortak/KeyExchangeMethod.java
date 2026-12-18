package proje.ortak;

/** Kullanıcının seçebildiği anahtar yöntemleri (Mert). */
public enum KeyExchangeMethod {
    RSA, DH, ECDH, KYBER;

    public KeyExchange create() {
        if (this == KYBER) {
            return new KyberKeyExchange();
        }
        throw new UnsupportedOperationException("Mert yazacak: " + this);
    }
}
