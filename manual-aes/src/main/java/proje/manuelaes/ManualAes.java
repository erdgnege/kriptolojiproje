package proje.manuelaes;

/** Kütüphanesiz AES-128 (Muhammet). */
public final class ManualAes {
    private ManualAes() {}

    /** 16 baytlık anahtarla 16 baytlık tek bloğu şifreler. */
    public static byte[] encryptBlock(byte[] key, byte[] block) {
        throw new UnsupportedOperationException("Muhammet yazacak");
    }

    /** PKCS#7 dolgulu ECB. */
    public static byte[] encryptEcb(byte[] key, byte[] plain) {
        throw new UnsupportedOperationException("Muhammet yazacak");
    }

    /** PKCS#7 dolgulu CBC. */
    public static byte[] encryptCbc(byte[] key, byte[] iv, byte[] plain) {
        throw new UnsupportedOperationException("Muhammet yazacak");
    }
}
