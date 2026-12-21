package proje.ortak;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * PDF'i paketlere böler (Muhammet). Anahtarı bilmez; şifrelemeyi sink yapar.
 *
 * Üretilen paketler: FILE_START (dosyaAdı|boyut|sha256Hex), sıra numaralı
 * FILE_CHUNK paketleri (4 bayt sıra no + en fazla 16384 bayt) ve boş FILE_END.
 * Bir dosyanın bütün paketleri aynı mesaj numarasını taşır.
 * Dosya belleğe bütünüyle alınmaz; 16 KB'lık parçalar halinde okunur.
 */
public final class FileSender {
    public interface PacketSink {
        void send(Packet p) throws Exception;
    }

    /** Bir FILE_CHUNK paketindeki en fazla veri miktarı. */
    public static final int CHUNK_SIZE = 16384;

    private static final byte[] PDF_MAGIC = "%PDF-".getBytes(StandardCharsets.US_ASCII);

    private FileSender() {}

    public static void send(Path pdf, int messageId, PacketSink sink) throws Exception {
        if (pdf == null || !Files.isRegularFile(pdf)) {
            throw new IOException("Dosya bulunamadı: " + pdf);
        }
        if (!isPdf(pdf)) {
            throw new IOException("Seçilen dosya PDF değil: " + pdf.getFileName());
        }
        long size = Files.size(pdf);
        String sha = sha256Hex(pdf);
        String name = safeName(pdf.getFileName().toString());

        byte[] startPayload = (name + "|" + size + "|" + sha).getBytes(StandardCharsets.UTF_8);
        sink.send(new Packet(PacketType.FILE_START, messageId, startPayload));

        try (InputStream in = Files.newInputStream(pdf)) {
            byte[] buf = new byte[CHUNK_SIZE];
            int seq = 0;
            int n;
            while ((n = in.readNBytes(buf, 0, CHUNK_SIZE)) > 0) {
                ByteBuffer bb = ByteBuffer.allocate(4 + n); // big-endian
                bb.putInt(seq++);
                bb.put(buf, 0, n);
                sink.send(new Packet(PacketType.FILE_CHUNK, messageId, bb.array()));
            }
        }
        sink.send(new Packet(PacketType.FILE_END, messageId, new byte[0]));
    }

    /** Dosya "%PDF-" ile başlıyor mu? */
    public static boolean isPdf(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            byte[] head = in.readNBytes(PDF_MAGIC.length);
            return Arrays.equals(head, PDF_MAGIC);
        }
    }

    /** Dosyanın SHA-256 özetini parça parça okuyarak hesaplar. */
    public static String sha256Hex(Path file) throws IOException {
        MessageDigest md = sha256();
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buf = new byte[CHUNK_SIZE];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
        }
        return HexFormat.of().formatHex(md.digest());
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 bulunamadı", e);
        }
    }

    /** "|" ayırıcı olduğu için addan çıkarılır. */
    private static String safeName(String name) {
        String s = name.replace('|', '_');
        return s.isBlank() ? "dosya.pdf" : s;
    }
}