package proje.istemci;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import java.util.stream.Stream;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import proje.ortak.AesGcm;
import proje.ortak.FileReceiver;
import proje.ortak.FileSender;
import proje.ortak.KeyExchange;
import proje.ortak.KeyExchangeMethod;
import proje.ortak.Packet;
import proje.ortak.PacketProtocol;
import proje.ortak.PacketType;

@Timeout(10)
class ClientConnectionTest {

    private final ExecutorService pool = Executors.newSingleThreadExecutor();

    /** Dosya testlerinde benzersiz istemci adı: received_files/<ad> klasörü başka testlerle karışmaz. */
    private final String ad = "test-" + UUID.randomUUID().toString().substring(0, 8);

    @TempDir
    Path gecici;

    @AfterEach
    void kapat() throws IOException {
        pool.shutdownNow();
        // Testin oluşturduğu received_files/<ad> klasörünü sil; received_files boş kaldıysa onu da sil
        Path klasor = Path.of("received_files", ad);
        if (Files.exists(klasor)) {
            try (Stream<Path> s = Files.walk(klasor)) {
                for (Path p : s.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(p);
                }
            }
        }
        Path kok = Path.of("received_files");
        if (Files.isDirectory(kok)) {
            try (Stream<Path> s = Files.list(kok)) {
                if (s.findAny().isEmpty()) {
                    Files.deleteIfExists(kok);
                }
            }
        }
    }

    /** Listener'a gelen olayları kuyruklarda toplar. */
    private static final class KayitListener implements ClientListener {
        final BlockingQueue<String> durumlar = new LinkedBlockingQueue<>();
        final BlockingQueue<String> metinler = new LinkedBlockingQueue<>();
        final BlockingQueue<Integer> acklar = new LinkedBlockingQueue<>();
        final BlockingQueue<String> hatalar = new LinkedBlockingQueue<>();
        final BlockingQueue<Path> dosyalar = new LinkedBlockingQueue<>();

        @Override public void onStatus(String message) { durumlar.add(message); }
        @Override public void onText(String text) { metinler.add(text); }
        @Override public void onFile(Path savedFile) { dosyalar.add(savedFile); }
        @Override public void onAck(int messageId) { acklar.add(messageId); }
        @Override public void onError(String message) { hatalar.add(message); }
    }

    private static Packet paket(PacketType tip, int id, String veri) {
        return new Packet(tip, id, veri.getBytes(StandardCharsets.UTF_8));
    }

    private static String metin(Packet p) {
        return new String(p.payload(), StandardCharsets.UTF_8);
    }

    /**
     * Sahte sunucu işini bitirince soketi kapatır; istemcinin bunu "Sunucuyla bağlantı koptu"
     * diye bildirmesi beklenen davranıştır. Onun dışındaki hatalar döndürülür.
     */
    private static List<String> beklenmeyenHatalar(KayitListener l) {
        return l.hatalar.stream().filter(h -> !h.equals("Sunucuyla bağlantı koptu")).toList();
    }

    @Test
    void guvensizModdaHelloReadyTextAckAkisi() throws Exception {
        try (ServerSocket ss = new ServerSocket(0)) {
            Future<Void> sunucu = pool.submit(() -> {
                try (Socket s = ss.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    DataOutputStream out = new DataOutputStream(s.getOutputStream());

                    Packet hello = PacketProtocol.read(in);
                    assertEquals(PacketType.HELLO, hello.type());
                    assertEquals("A|GUVENSIZ|YOK", metin(hello));
                    PacketProtocol.write(out, new Packet(PacketType.READY, 0, new byte[0]));

                    // İstemciden gelen metin ve ona ACK
                    Packet text = PacketProtocol.read(in);
                    assertEquals(PacketType.TEXT, text.type());
                    assertEquals(1, text.messageId());
                    assertEquals("Merhaba şifresiz dünya ğüşıöç", metin(text));
                    PacketProtocol.write(out, new Packet(PacketType.ACK, text.messageId(), new byte[0]));

                    // İstemciye metin gönder, ACK bekle
                    PacketProtocol.write(out, paket(PacketType.TEXT, 42, "Selam A"));
                    Packet ack = PacketProtocol.read(in);
                    assertEquals(PacketType.ACK, ack.type());
                    assertEquals(42, ack.messageId());
                    assertArrayEquals(new byte[0], ack.payload());
                    return null;
                }
            });

            KayitListener l = new KayitListener();
            try (ClientConnection c = new ClientConnection("127.0.0.1", ss.getLocalPort(), "A",
                    false, null, l)) {
                c.connect();
                assertEquals(1, c.sendText("Merhaba şifresiz dünya ğüşıöç"));

                assertEquals(1, l.acklar.poll(5, TimeUnit.SECONDS));
                assertEquals("Selam A", l.metinler.poll(5, TimeUnit.SECONDS));
                sunucu.get(5, TimeUnit.SECONDS);
            }
            assertEquals(1, l.durumlar.size());
        }
    }

    @Test
    void errorPaketiBaglantiyiReddeder() throws Exception {
        try (ServerSocket ss = new ServerSocket(0)) {
            Future<Integer> sunucu = pool.submit(() -> {
                try (Socket s = ss.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    DataOutputStream out = new DataOutputStream(s.getOutputStream());
                    PacketProtocol.read(in); // HELLO
                    PacketProtocol.write(out, paket(PacketType.ERROR, 0, "Bu ad zaten kullanımda"));
                    // İstemci soketi kapattıysa read -1 (EOF) döner
                    return in.read();
                }
            });

            KayitListener l = new KayitListener();
            ClientConnection c = new ClientConnection("127.0.0.1", ss.getLocalPort(), "A",
                    false, null, l);
            IOException e = assertThrows(IOException.class, c::connect);
            assertEquals("Bu ad zaten kullanımda", e.getMessage());
            assertEquals(-1, sunucu.get(5, TimeUnit.SECONDS));
            assertEquals(0, l.durumlar.size());
            c.close();
            c.close(); // idempotent
        }
    }

    /** Sahte sunucu tarafında Kyber el sıkışması: HELLO -> KEX_SERVER -> KEX_CLIENT -> READY. Oturum anahtarını döndürür. */
    private static byte[] kyberElSikismasi(DataInputStream in, DataOutputStream out) throws Exception {
        return kyberElSikismasi(in, out, "A");
    }

    private static byte[] kyberElSikismasi(DataInputStream in, DataOutputStream out, String ad) throws Exception {
        Packet hello = PacketProtocol.read(in);
        assertEquals(PacketType.HELLO, hello.type());
        assertEquals(ad + "|GUVENLI|KYBER", metin(hello));
        KeyExchange kex = KeyExchangeMethod.KYBER.create();
        KeyPair kp = kex.generateKeyPair();
        PacketProtocol.write(out, new Packet(PacketType.KEX_SERVER, 0, kp.getPublic().getEncoded()));
        Packet kexClient = PacketProtocol.read(in);
        assertEquals(PacketType.KEX_CLIENT, kexClient.type());
        byte[] key = kex.serverFinish(kp, kexClient.payload());
        PacketProtocol.write(out, new Packet(PacketType.READY, 0, new byte[0]));
        return key;
    }

    private static Packet sifreliMetin(byte[] key, int id, String veri) throws Exception {
        return new Packet(PacketType.TEXT, id, AesGcm.encrypt(key, veri.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void kyberIleSifreliTextAckAkisi() throws Exception {
        String gidenMetin = "Gizli mesaj ğüşıöç";
        try (ServerSocket ss = new ServerSocket(0)) {
            Future<Void> sunucu = pool.submit(() -> {
                try (Socket s = ss.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    DataOutputStream out = new DataOutputStream(s.getOutputStream());
                    byte[] key = kyberElSikismasi(in, out);

                    // İstemciden gelen metin ağda şifreli olmalı
                    Packet text = PacketProtocol.read(in);
                    assertEquals(PacketType.TEXT, text.type());
                    assertEquals(1, text.messageId());
                    assertFalse(Arrays.equals(gidenMetin.getBytes(StandardCharsets.UTF_8), text.payload()));
                    assertEquals(gidenMetin, new String(AesGcm.decrypt(key, text.payload()), StandardCharsets.UTF_8));
                    PacketProtocol.write(out, new Packet(PacketType.ACK, 1, new byte[0]));

                    // İstemciye şifreli metin, ACK bekle
                    PacketProtocol.write(out, sifreliMetin(key, 7, "Sunucudan şifreli selam"));
                    Packet ack = PacketProtocol.read(in);
                    assertEquals(PacketType.ACK, ack.type());
                    assertEquals(7, ack.messageId());
                    return null;
                }
            });

            KayitListener l = new KayitListener();
            try (ClientConnection c = new ClientConnection("127.0.0.1", ss.getLocalPort(), "A",
                    true, KeyExchangeMethod.KYBER, l)) {
                c.connect();
                assertEquals(1, c.sendText(gidenMetin));
                assertEquals(1, l.acklar.poll(5, TimeUnit.SECONDS));
                assertEquals("Sunucudan şifreli selam", l.metinler.poll(5, TimeUnit.SECONDS));
                sunucu.get(5, TimeUnit.SECONDS);
            }
        }
    }

    @Test
    void bozukSifreliVeriHataVerirVeAckGonderilmez() throws Exception {
        try (ServerSocket ss = new ServerSocket(0)) {
            Future<Packet> sunucu = pool.submit(() -> {
                try (Socket s = ss.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    DataOutputStream out = new DataOutputStream(s.getOutputStream());
                    byte[] key = kyberElSikismasi(in, out);

                    Packet bozuk = sifreliMetin(key, 8, "bozulacak");
                    bozuk.payload()[bozuk.payload().length - 1] ^= 0x01; // etiketin bir biti
                    PacketProtocol.write(out, bozuk);
                    // Ardından sağlam paket: istemciden gelen ilk paket ACK 9 olmalı (ACK 8 değil)
                    PacketProtocol.write(out, sifreliMetin(key, 9, "sağlam"));
                    return PacketProtocol.read(in);
                }
            });

            KayitListener l = new KayitListener();
            try (ClientConnection c = new ClientConnection("127.0.0.1", ss.getLocalPort(), "A",
                    true, KeyExchangeMethod.KYBER, l)) {
                c.connect();
                assertEquals("Şifre çözülemedi", l.hatalar.poll(5, TimeUnit.SECONDS));
                assertEquals("sağlam", l.metinler.poll(5, TimeUnit.SECONDS));
                Packet ilk = sunucu.get(5, TimeUnit.SECONDS);
                assertEquals(PacketType.ACK, ilk.type());
                assertEquals(9, ilk.messageId());
                assertNull(l.metinler.poll());
            }
        }
    }

    // ---------- Gün 3: PDF gönderme ve alma ----------

    private static void guvensizElSikismasi(DataInputStream in, DataOutputStream out, String ad) throws IOException {
        Packet hello = PacketProtocol.read(in);
        assertEquals(PacketType.HELLO, hello.type());
        assertEquals(ad + "|GUVENSIZ|YOK", metin(hello));
        PacketProtocol.write(out, new Packet(PacketType.READY, 0, new byte[0]));
    }

    /** "%PDF-" ile başlayan sahte PDF; 40 000 bayt -> üç FILE_CHUNK (16 + 16 + ~8 KB). */
    private Path sahtePdf(String dosyaAdi, int boyut, long tohum) throws IOException {
        byte[] icerik = new byte[boyut];
        new Random(tohum).nextBytes(icerik);
        System.arraycopy("%PDF-1.7\n".getBytes(StandardCharsets.US_ASCII), 0, icerik, 0, 9);
        Path pdf = gecici.resolve(dosyaAdi);
        Files.write(pdf, icerik);
        return pdf;
    }

    /** Sahte sunucu: istemciden FILE_END'e kadar tüm paketleri ağdaki (ham) hâliyle okur. */
    private static List<Packet> dosyaPaketleriniOku(DataInputStream in) throws IOException {
        List<Packet> paketler = new ArrayList<>();
        Packet p;
        do {
            p = PacketProtocol.read(in);
            paketler.add(p);
        } while (p.type() != PacketType.FILE_END);
        return paketler;
    }

    /** Ham paketleri (key != null ise çözerek) FileReceiver ile birleştirir; kaydedilen yolu döndürür. */
    private static Path birlestir(List<Packet> paketler, byte[] key, Path klasor) throws Exception {
        FileReceiver r = new FileReceiver(klasor);
        Path kayit = null;
        for (Packet p : paketler) {
            byte[] duz = key == null ? p.payload() : AesGcm.decrypt(key, p.payload());
            switch (p.type()) {
                case FILE_START -> r.start(duz);
                case FILE_CHUNK -> r.chunk(duz);
                case FILE_END -> kayit = r.finish();
                default -> throw new AssertionError("Beklenmeyen paket: " + p.type());
            }
        }
        return kayit;
    }

    /** Sahte sunucudan istemciye dosya paketleri (key != null ise şifreli). */
    private static List<Packet> dosyaPaketleriUret(Path pdf, int id, byte[] key) throws Exception {
        List<Packet> paketler = new ArrayList<>();
        FileSender.send(pdf, id, p -> paketler.add(
                key == null ? p : new Packet(p.type(), p.messageId(), AesGcm.encrypt(key, p.payload()))));
        return paketler;
    }

    private static void hepsiniYaz(DataOutputStream out, List<Packet> paketler) throws IOException {
        for (Packet p : paketler) PacketProtocol.write(out, p);
    }

    private void pdfGidipGelir(boolean guvenli) throws Exception {
        Path giden = sahtePdf("odev.pdf", 40_000, 1);
        Path gelen = sahtePdf("cevap.pdf", 40_000, 2);
        Path sunucuKlasoru = gecici.resolve("sunucu");

        try (ServerSocket ss = new ServerSocket(0)) {
            Future<Path> sunucu = pool.submit(() -> {
                try (Socket s = ss.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    DataOutputStream out = new DataOutputStream(s.getOutputStream());
                    byte[] key = null;
                    if (guvenli) {
                        key = kyberElSikismasi(in, out, ad);
                    } else {
                        guvensizElSikismasi(in, out, ad);
                    }

                    // 1) İstemcinin gönderdiği PDF: START + 3 CHUNK + END, hepsi aynı numara
                    List<Packet> ham = dosyaPaketleriniOku(in);
                    assertEquals(5, ham.size());
                    assertEquals(PacketType.FILE_START, ham.get(0).type());
                    for (Packet p : ham) assertEquals(1, p.messageId());
                    if (guvenli) {
                        // Ağda düz veri görünmemeli: her paket IV + şifreli + etiket (28 bayt fazla)
                        for (Packet p : ham) {
                            byte[] duz = AesGcm.decrypt(key, p.payload());
                            assertEquals(duz.length + 28, p.payload().length);
                            if (duz.length > 0) { // FILE_END boş: yalnızca IV + etiket
                                assertFalse(Arrays.equals(duz, Arrays.copyOfRange(p.payload(), 0, duz.length)));
                                assertFalse(Arrays.equals(duz, Arrays.copyOfRange(p.payload(), 12, 12 + duz.length)));
                            }
                        }
                    }
                    Path kayit = birlestir(ham, key, sunucuKlasoru);
                    PacketProtocol.write(out, new Packet(PacketType.ACK, 1, new byte[0]));

                    // 2) Sunucudan istemciye PDF, ACK bekle
                    hepsiniYaz(out, dosyaPaketleriUret(gelen, 50, key));
                    Packet ack = PacketProtocol.read(in);
                    assertEquals(PacketType.ACK, ack.type());
                    assertEquals(50, ack.messageId());
                    assertEquals(0, ack.payload().length);
                    return kayit;
                }
            });

            KayitListener l = new KayitListener();
            try (ClientConnection c = new ClientConnection("127.0.0.1", ss.getLocalPort(), ad,
                    guvenli, guvenli ? KeyExchangeMethod.KYBER : null, l)) {
                c.connect();
                assertEquals(1, c.sendPdf(giden));
                assertEquals(1, l.acklar.poll(5, TimeUnit.SECONDS));

                Path alinan = l.dosyalar.poll(5, TimeUnit.SECONDS);
                assertNotNull(alinan, "Dosya alınamadı: " + l.hatalar);
                assertEquals(Path.of("received_files", ad).toAbsolutePath().normalize(),
                        alinan.toAbsolutePath().normalize().getParent());
                assertArrayEquals(Files.readAllBytes(gelen), Files.readAllBytes(alinan));

                Path sunucudaki = sunucu.get(5, TimeUnit.SECONDS);
                assertArrayEquals(Files.readAllBytes(giden), Files.readAllBytes(sunucudaki));
                assertEquals(List.of(), beklenmeyenHatalar(l));
            }
        }
    }

    @Test
    void guvensizPdfGonderAlVeAck() throws Exception {
        pdfGidipGelir(false);
    }

    @Test
    void kyberIleSifreliPdfGonderAlVeAck() throws Exception {
        pdfGidipGelir(true);
    }

    @Test
    void pdfOlmayanDosyaIstisnaFirlatirVeHicPaketGitmez() throws Exception {
        Path txt = gecici.resolve("notlar.pdf");
        Files.writeString(txt, "Bu bir PDF değil", StandardCharsets.UTF_8);

        try (ServerSocket ss = new ServerSocket(0)) {
            Future<Packet> sunucu = pool.submit(() -> {
                try (Socket s = ss.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    DataOutputStream out = new DataOutputStream(s.getOutputStream());
                    guvensizElSikismasi(in, out, ad);
                    return PacketProtocol.read(in); // ilk gelen paket
                }
            });

            KayitListener l = new KayitListener();
            try (ClientConnection c = new ClientConnection("127.0.0.1", ss.getLocalPort(), ad,
                    false, null, l)) {
                c.connect();
                IOException e = assertThrows(IOException.class, () -> c.sendPdf(txt));
                assertTrue(e.getMessage().contains("PDF değil"), e.getMessage());
                // Hiç FILE_* paketi gitmemiş olmalı: sunucunun aldığı ilk paket bu metin
                c.sendText("sonra");
                Packet ilk = sunucu.get(5, TimeUnit.SECONDS);
                assertEquals(PacketType.TEXT, ilk.type());
                assertEquals("sonra", metin(ilk));
            }
        }
    }

    @Test
    void bozukEtiketliDosyaParcasiHataVerirVeAckGonderilmez() throws Exception {
        Path bozulacak = sahtePdf("bozuk.pdf", 40_000, 3);
        Path saglam = sahtePdf("saglam.pdf", 10_000, 4);

        try (ServerSocket ss = new ServerSocket(0)) {
            Future<Packet> sunucu = pool.submit(() -> {
                try (Socket s = ss.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    DataOutputStream out = new DataOutputStream(s.getOutputStream());
                    byte[] key = kyberElSikismasi(in, out, ad);

                    List<Packet> bozuk = dosyaPaketleriUret(bozulacak, 60, key);
                    byte[] ikinciParca = bozuk.get(2).payload(); // START, CHUNK0, CHUNK1 ...
                    ikinciParca[ikinciParca.length - 1] ^= 0x01;   // GCM etiketinin bir biti
                    hepsiniYaz(out, bozuk);
                    hepsiniYaz(out, dosyaPaketleriUret(saglam, 61, key));
                    // Bozuk dosyaya (60) ACK gelmemeli: istemciden gelen ilk paket ACK 61
                    return PacketProtocol.read(in);
                }
            });

            KayitListener l = new KayitListener();
            try (ClientConnection c = new ClientConnection("127.0.0.1", ss.getLocalPort(), ad,
                    true, KeyExchangeMethod.KYBER, l)) {
                c.connect();
                assertEquals("Şifre çözülemedi", l.hatalar.poll(5, TimeUnit.SECONDS));
                Path alinan = l.dosyalar.poll(5, TimeUnit.SECONDS);
                assertNotNull(alinan);
                assertArrayEquals(Files.readAllBytes(saglam), Files.readAllBytes(alinan));

                Packet ilk = sunucu.get(5, TimeUnit.SECONDS);
                assertEquals(PacketType.ACK, ilk.type());
                assertEquals(61, ilk.messageId());
                // Kalan bozuk parçalar için hata yağmamalı, yarım .part dosyası kalmamalı
                assertEquals(List.of(), beklenmeyenHatalar(l));
                assertNull(l.dosyalar.poll());
                try (Stream<Path> s = Files.list(Path.of("received_files", ad))) {
                    assertEquals(List.of("saglam.pdf"), s.map(p -> p.getFileName().toString()).toList());
                }
            }
        }
    }

    @Test
    void eksikParcaliDosyaHataVerirVeAckGonderilmez() throws Exception {
        Path pdf = sahtePdf("eksik.pdf", 40_000, 5);

        try (ServerSocket ss = new ServerSocket(0)) {
            Future<Packet> sunucu = pool.submit(() -> {
                try (Socket s = ss.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    DataOutputStream out = new DataOutputStream(s.getOutputStream());
                    guvensizElSikismasi(in, out, ad);

                    List<Packet> paketler = dosyaPaketleriUret(pdf, 70, null);
                    paketler.remove(2); // CHUNK1 kayboldu: START, CHUNK0, CHUNK2, END
                    hepsiniYaz(out, paketler);
                    PacketProtocol.write(out, paket(PacketType.TEXT, 71, "devam"));
                    return PacketProtocol.read(in);
                }
            });

            KayitListener l = new KayitListener();
            try (ClientConnection c = new ClientConnection("127.0.0.1", ss.getLocalPort(), ad,
                    false, null, l)) {
                c.connect();
                String hata = l.hatalar.poll(5, TimeUnit.SECONDS);
                assertNotNull(hata);
                assertTrue(hata.startsWith("Dosya alınamadı: Parça sırası hatalı"), hata);
                assertEquals("devam", l.metinler.poll(5, TimeUnit.SECONDS));

                Packet ilk = sunucu.get(5, TimeUnit.SECONDS);
                assertEquals(PacketType.ACK, ilk.type());
                assertEquals(71, ilk.messageId());
                assertEquals(List.of(), beklenmeyenHatalar(l));
                assertNull(l.dosyalar.poll());
                try (Stream<Path> s = Files.list(Path.of("received_files", ad))) {
                    assertEquals(0, s.count(), "Yarım dosya silinmemiş");
                }
            }
        }
    }

    @Test
    void guvenliModdaYontemZorunlu() {
        assertThrows(IllegalArgumentException.class,
                () -> new ClientConnection("127.0.0.1", 1, "A", true, null, new KayitListener()));
    }
}
