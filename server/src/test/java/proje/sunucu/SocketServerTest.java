package proje.sunucu;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import proje.istemci.ClientConnection;
import proje.istemci.ClientListener;
import proje.ortak.KeyExchangeMethod;
import proje.ortak.Packet;
import proje.ortak.PacketType;

/** Sunucuyu gerçek soketle ve Mert'in gerçek istemcisiyle dener. */
class SocketServerTest {
    private SocketServer server;
    private Path sunucuKlasoru;
    private Path istemciKlasoru;

    /** İstemciye gelen olayları sırayla biriktirir. */
    private static final class Kayit implements ClientListener {
        final BlockingQueue<String> olaylar = new LinkedBlockingQueue<>();

        public void onStatus(String m) {}
        public void onText(String t) { olaylar.add("METIN:" + t); }
        public void onFile(Path f) { olaylar.add("DOSYA:" + f); }
        public void onAck(int id) { olaylar.add("ACK:" + id); }
        public void onError(String m) { olaylar.add("HATA:" + m); }

        String bekle() throws InterruptedException {
            String s = olaylar.poll(5, TimeUnit.SECONDS);
            if (s == null) throw new AssertionError("5 saniyede olay gelmedi");
            return s;
        }
    }

    @BeforeEach
    void baslat() throws IOException {
        sunucuKlasoru = Files.createTempDirectory("sunucu");
        istemciKlasoru = Files.createTempDirectory("istemci");
        server = new SocketServer(0, sunucuKlasoru);
        Thread t = new Thread(server::serve);
        t.setDaemon(true);
        t.start();
    }

    @AfterEach
    void durdur() throws IOException {
        server.close();
    }

    private ClientConnection baglan(String ad, KeyExchangeMethod yontem, Kayit kayit) throws Exception {
        ClientConnection c = new ClientConnection("127.0.0.1", server.getPort(), ad,
                yontem != null, yontem, kayit);
        c.connect();
        return c;
    }

    @Test
    void guvensizMetinIkiYondeGiderVeAckDoner() throws Exception {
        Kayit a = new Kayit(), b = new Kayit();
        try (ClientConnection ca = baglan("A", null, a); ClientConnection cb = baglan("B", null, b)) {
            int id = ca.sendText("Merhaba B, şifresiz mesaj");
            assertEquals("METIN:Merhaba B, şifresiz mesaj", b.bekle());
            assertEquals("ACK:" + id, a.bekle());

            int id2 = cb.sendText("Merhaba A");
            assertEquals("METIN:Merhaba A", a.bekle());
            assertEquals("ACK:" + id2, b.bekle());
        }
    }

    @Test
    void karsiIstemciYoksaHataGelir() throws Exception {
        Kayit a = new Kayit();
        try (ClientConnection ca = baglan("A", null, a)) {
            ca.sendText("kimse yok mu?");
            assertEquals("HATA:Karşı istemci bağlı değil", a.bekle());
        }
    }

    @Test
    void ucuncuIstemciReddedilir() throws Exception {
        try (ClientConnection ca = baglan("A", null, new Kayit());
             ClientConnection cb = baglan("B", null, new Kayit())) {
            IOException e = assertThrows(IOException.class, () -> baglan("C", null, new Kayit()));
            assertTrue(e.getMessage().startsWith("Sunucu dolu"), e.getMessage());
        }
    }

    @Test
    void ayniAdIkinciKezKullanilamaz() throws Exception {
        try (ClientConnection ca = baglan("A", null, new Kayit())) {
            IOException e = assertThrows(IOException.class, () -> baglan("A", null, new Kayit()));
            assertTrue(e.getMessage().startsWith("Bu ad zaten"), e.getMessage());
        }
    }

    @Test
    void ayrilanIstemcininYeriBosalir() throws Exception {
        Kayit a = new Kayit();
        try (ClientConnection ca = baglan("A", null, a)) {
            baglan("B", null, new Kayit()).close();
            Thread.sleep(300); // sunucunun kopmayı fark etmesi için
            try (ClientConnection cc = baglan("C", null, new Kayit())) {
                ca.sendText("C'ye");
            }
        }
    }

    @Test
    void dortYontemleAnahtarDegisimiTamamlanir() throws Exception {
        for (KeyExchangeMethod y : KeyExchangeMethod.values()) {
            // connect() yalnızca READY gelirse döner: anahtar değişimi sunucuda da bitmiş demektir
            baglan("A-" + y, y, new Kayit()).close();
            Thread.sleep(200);
        }
    }

    @Test
    void sunucuSahteHelloyuReddeder() throws Exception {
        IOException e = assertThrows(IOException.class, () -> new ClientConnection(
                "127.0.0.1", server.getPort(), "A|X", false, null, new Kayit()).connect());
        assertTrue(e.getMessage().contains("HELLO"), e.getMessage());
    }

    // ---------- Gün 3: yeniden şifreleme ve dosya ----------

    @Test
    void guvenliMetinFarkliYontemlerArasindaYenidenSifrelenir() throws Exception {
        Kayit a = new Kayit(), b = new Kayit();
        try (ClientConnection ca = baglan("A", KeyExchangeMethod.RSA, a);
             ClientConnection cb = baglan("B", KeyExchangeMethod.KYBER, b)) {
            // A'nın anahtarıyla şifreli gider; B ancak sunucu kendi anahtarıyla yeniden şifrelerse okuyabilir
            int id = ca.sendText("Gizli mesaj: ğüşıöç");
            assertEquals("METIN:Gizli mesaj: ğüşıöç", b.bekle());
            assertEquals("ACK:" + id, a.bekle());

            int id2 = cb.sendText("Cevap");
            assertEquals("METIN:Cevap", a.bekle());
            assertEquals("ACK:" + id2, b.bekle());
        }
    }

    @Test
    void guvenliIleGuvensizIstemciKonusabilir() throws Exception {
        Kayit a = new Kayit(), b = new Kayit();
        try (ClientConnection ca = baglan("A", KeyExchangeMethod.ECDH, a);
             ClientConnection cb = baglan("B", null, b)) {
            int id = ca.sendText("A şifreli gönderdi, B düz alır");
            assertEquals("METIN:A şifreli gönderdi, B düz alır", b.bekle());
            assertEquals("ACK:" + id, a.bekle());
            int id2 = cb.sendText("B düz gönderdi, A şifreli alır");
            assertEquals("METIN:B düz gönderdi, A şifreli alır", a.bekle());
            assertEquals("ACK:" + id2, b.bekle());
        }
    }

    @Test
    void bozukSifreliPaketIletilmez() throws Exception {
        try (HamIstemci a = new HamIstemci(server.getPort(), "A", KeyExchangeMethod.ECDH);
             HamIstemci b = new HamIstemci(server.getPort(), "B", KeyExchangeMethod.DH)) {
            a.hamGonder(new Packet(PacketType.TEXT, 1, new byte[40])); // geçerli GCM etiketi yok
            Packet hata = a.beklenen(PacketType.ERROR);
            assertTrue(new String(hata.payload(), StandardCharsets.UTF_8).startsWith("Şifre çözülemedi"));
            // B'ye hiçbir şey gitmemeli: bir sonraki geçerli mesaj ilk gelen olmalı
            a.gonder(new Packet(PacketType.TEXT, 2, "sağlam".getBytes(StandardCharsets.UTF_8)));
            Packet p = b.beklenen(PacketType.TEXT);
            assertEquals(2, p.messageId());
        }
    }

    @Test
    void guvenliPdfSunucudaKaydedilirVeAliciyaAynenUlasir() throws Exception {
        pdfDene(KeyExchangeMethod.DH, KeyExchangeMethod.KYBER);
    }

    @Test
    void guvensizPdfSunucudaKaydedilirVeAliciyaAynenUlasir() throws Exception {
        pdfDene(null, null);
    }

    /** 40 KB'lık sahte PDF: üç parçaya bölünür (16 + 16 + 8 KB). */
    private void pdfDene(KeyExchangeMethod ya, KeyExchangeMethod yb) throws Exception {
        byte[] icerik = new byte[40_000];
        new java.util.Random(1).nextBytes(icerik);
        System.arraycopy("%PDF-1.7\n".getBytes(StandardCharsets.US_ASCII), 0, icerik, 0, 9);
        Path pdf = Files.createTempDirectory("gonderilen").resolve("odev.pdf");
        Files.write(pdf, icerik);

        try (HamIstemci a = new HamIstemci(server.getPort(), "A", ya);
             HamIstemci b = new HamIstemci(server.getPort(), "B", yb)) {
            a.pdfGonder(pdf, 5);
            Path alinan = b.dosyaAl(istemciKlasoru);
            assertArrayEquals(icerik, Files.readAllBytes(alinan));
            assertArrayEquals(icerik, Files.readAllBytes(sunucuKlasoru.resolve("odev.pdf")));
        }
    }
}
