package proje.istemci;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import proje.ortak.AesGcm;
import proje.ortak.KeyExchange;
import proje.ortak.KeyExchangeMethod;
import proje.ortak.Packet;
import proje.ortak.PacketProtocol;
import proje.ortak.PacketType;

@Timeout(10)
class ClientConnectionTest {

    private final ExecutorService pool = Executors.newSingleThreadExecutor();

    @AfterEach
    void kapat() {
        pool.shutdownNow();
    }

    /** Listener'a gelen olayları kuyruklarda toplar. */
    private static final class KayitListener implements ClientListener {
        final BlockingQueue<String> durumlar = new LinkedBlockingQueue<>();
        final BlockingQueue<String> metinler = new LinkedBlockingQueue<>();
        final BlockingQueue<Integer> acklar = new LinkedBlockingQueue<>();
        final BlockingQueue<String> hatalar = new LinkedBlockingQueue<>();

        @Override public void onStatus(String message) { durumlar.add(message); }
        @Override public void onText(String text) { metinler.add(text); }
        @Override public void onFile(Path savedFile) { }
        @Override public void onAck(int messageId) { acklar.add(messageId); }
        @Override public void onError(String message) { hatalar.add(message); }
    }

    private static Packet paket(PacketType tip, int id, String veri) {
        return new Packet(tip, id, veri.getBytes(StandardCharsets.UTF_8));
    }

    private static String metin(Packet p) {
        return new String(p.payload(), StandardCharsets.UTF_8);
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
        Packet hello = PacketProtocol.read(in);
        assertEquals(PacketType.HELLO, hello.type());
        assertEquals("A|GUVENLI|KYBER", metin(hello));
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

    @Test
    void guvenliModdaYontemZorunlu() {
        assertThrows(IllegalArgumentException.class,
                () -> new ClientConnection("127.0.0.1", 1, "A", true, null, new KayitListener()));
    }
}
