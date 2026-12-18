package proje.ortak;

/** Paketin ne taşıdığını söyleyen 1 baytlık kod. */
public enum PacketType {
    HELLO(1), KEX_SERVER(2), KEX_CLIENT(3), READY(4), TEXT(5),
    FILE_START(6), FILE_CHUNK(7), FILE_END(8), ACK(9), ERROR(10);

    public final int code;

    PacketType(int code) {
        this.code = code;
    }

    /** Güvenli modda verisi AES ile şifrelenen tipler: metin ve dosya paketleri. */
    public boolean encrypted() {
        return code >= 5 && code <= 8;
    }

    public static PacketType of(int code) {
        for (PacketType t : values()) {
            if (t.code == code) return t;
        }
        throw new IllegalArgumentException("Bilinmeyen paket tipi: " + code);
    }
}
