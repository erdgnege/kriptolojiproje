package proje.ortak;

/** Kullanıcının seçebildiği anahtar yöntemleri (Mert). */
public enum KeyExchangeMethod {
    RSA, DH, ECDH, KYBER;

    public KeyExchange create() {
        return switch (this) {
            case RSA -> new RsaKeyExchange();
            case DH -> new DhKeyExchange();
            case ECDH -> new EcdhKeyExchange();
            case KYBER -> new KyberKeyExchange();
        };
    }
}
