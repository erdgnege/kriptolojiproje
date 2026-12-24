package proje.sunucu;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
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

/** Sunucuyu gerçek soketle ve Mert'in gerçek istemcisiyle dener. */
class SocketServerTest {
    private SocketServer server;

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
        server = new SocketServer(0);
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
}
