package proje.ortak;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

/**
 * Paketi bayta, baytı pakete çevirir. Sunucu ve istemci bu sınıfı birlikte kullanır.
 * Biçim: uzunluk (4 bayt) + tip (1 bayt) + mesaj no (4 bayt) + veri
 */
public final class PacketProtocol {
    public static final int PORT = 5050;
    /** Bozuk veya kötü niyetli bir uzunluk değeri belleği doldurmasın diye üst sınır (1 MB). */
    public static final int MAX_PAYLOAD = 1 << 20;

    private PacketProtocol() {}

    public static void write(DataOutputStream out, Packet p) throws IOException {
        // İki thread aynı anda yazarsa paketlerin baytları karışmasın
        synchronized (out) {
            out.writeInt(p.payload().length);
            out.writeByte(p.type().code);
            out.writeInt(p.messageId());
            out.write(p.payload());
            out.flush();
        }
    }

    public static Packet read(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > MAX_PAYLOAD) throw new IOException("Geçersiz uzunluk: " + len);
        PacketType type = PacketType.of(in.readUnsignedByte());
        int id = in.readInt();
        byte[] payload = new byte[len];
        // TCP veriyi parça parça getirebilir; readFully hepsi gelene kadar bekler
        in.readFully(payload);
        return new Packet(type, id, payload);
    }
}
