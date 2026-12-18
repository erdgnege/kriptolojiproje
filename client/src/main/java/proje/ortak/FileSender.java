package proje.ortak;

import java.nio.file.Path;

/** PDF'i paketlere böler (Muhammet). Anahtarı bilmez; şifrelemeyi sink yapar. */
public final class FileSender {
    public interface PacketSink {
        void send(Packet p) throws Exception;
    }

    private FileSender() {}

    public static void send(Path pdf, int messageId, PacketSink sink) throws Exception {
        throw new UnsupportedOperationException("Muhammet yazacak");
    }
}
