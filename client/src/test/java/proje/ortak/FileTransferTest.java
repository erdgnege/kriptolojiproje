package proje.ortak;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class FileTransferTest {

    /** "%PDF-" ile başlayan, verilen boyutta sahte bir PDF yazar. */
    static Path fakePdf(Path dir, String name, int size) throws IOException {
        byte[] data = new byte[size];
        new Random(size).nextBytes(data);
        byte[] magic = "%PDF-".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, data, 0, magic.length);
        Path p = dir.resolve(name);
        Files.write(p, data);
        return p;
    }

    static List<Packet> collect(Path pdf, int id) throws Exception {
        List<Packet> packets = new ArrayList<>();
        FileSender.send(pdf, id, packets::add);
        return packets;
    }

    static Path deliver(List<Packet> packets, Path targetDir) throws IOException {
        FileReceiver r = new FileReceiver(targetDir);
        Path result = null;
        for (Packet p : packets) {
            switch (p.type()) {
                case FILE_START -> r.start(p.payload());
                case FILE_CHUNK -> r.chunk(p.payload());
                case FILE_END -> result = r.finish();
                default -> throw new AssertionError("beklenmeyen paket " + p.type());
            }
        }
        return result;
    }

    void roundTrip(int size) throws Exception {
        Path src = Files.createTempDirectory("gonder");
        Path dst = Files.createTempDirectory("al");
        Path pdf = fakePdf(src, "ornek.pdf", size);
        List<Packet> packets = collect(pdf, 7);

        int expectedChunks = (size + FileSender.CHUNK_SIZE - 1) / FileSender.CHUNK_SIZE;
        assertEquals(expectedChunks + 2, packets.size());
        assertEquals(PacketType.FILE_START, packets.get(0).type());
        assertEquals(PacketType.FILE_END, packets.get(packets.size() - 1).type());
        for (Packet p : packets) {
            assertEquals(7, p.messageId());
            assertTrue(p.payload().length <= 4 + FileSender.CHUNK_SIZE);
        }

        Path got = deliver(packets, dst);
        assertEquals("ornek.pdf", got.getFileName().toString());
        assertArrayEquals(Files.readAllBytes(pdf), Files.readAllBytes(got));
    }

    @Test
    void kucukPdf() throws Exception {
        roundTrip(1000);
    }

    @Test
    void tamOlarak16384Bayt() throws Exception {
        roundTrip(16384);
    }

    @Test
    void birMegabayt() throws Exception {
        roundTrip(1024 * 1024);
    }

    @Test
    void pdfOlmayanDosyaReddedilir() throws Exception {
        Path dir = Files.createTempDirectory("gonder");
        Path txt = dir.resolve("not.pdf");
        Files.writeString(txt, "merhaba");
        IOException e = assertThrows(IOException.class, () -> collect(txt, 1));
        assertTrue(e.getMessage().contains("PDF değil"));
    }

    @Test
    void bozukParcaYarimDosyayiSiler() throws Exception {
        Path src = Files.createTempDirectory("gonder");
        Path dst = Files.createTempDirectory("al");
        List<Packet> packets = collect(fakePdf(src, "a.pdf", 40000), 1);
        byte[] tampered = packets.get(1).payload().clone();
        tampered[10] ^= 1;
        packets.set(1, new Packet(PacketType.FILE_CHUNK, 1, tampered));
        assertThrows(IOException.class, () -> deliver(packets, dst));
        try (Stream<Path> s = Files.list(dst)) {
            assertEquals(0L, s.count());
        }
    }

    @Test
    void siraHatasiYakalanir() throws Exception {
        Path src = Files.createTempDirectory("gonder");
        Path dst = Files.createTempDirectory("al");
        List<Packet> packets = collect(fakePdf(src, "a.pdf", 40000), 1);
        Packet second = packets.get(2);
        packets.set(2, packets.get(1));
        packets.set(1, second);
        assertThrows(IOException.class, () -> deliver(packets, dst));
    }

    @Test
    void klasorYoluAtilirVeAyniAdaNumaraEklenir() throws Exception {
        Path src = Files.createTempDirectory("gonder");
        Path dst = Files.createTempDirectory("al");
        Path pdf = fakePdf(src, "rapor.pdf", 500);
        String sha = FileSender.sha256Hex(pdf);
        byte[] data = Files.readAllBytes(pdf);

        for (int i = 0; i < 2; i++) {
            FileReceiver r = new FileReceiver(dst);
            r.start(("../../gizli/rapor.pdf|500|" + sha).getBytes(StandardCharsets.UTF_8));
            byte[] chunk = new byte[4 + data.length];
            System.arraycopy(data, 0, chunk, 4, data.length);
            r.chunk(chunk);
            Path got = r.finish();
            assertEquals(dst, got.getParent());
            assertEquals(i == 0 ? "rapor.pdf" : "rapor (1).pdf", got.getFileName().toString());
        }
        assertFalse(Files.exists(dst.resolve("gizli")));
    }
}