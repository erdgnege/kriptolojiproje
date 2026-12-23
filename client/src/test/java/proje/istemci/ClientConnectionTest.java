package proje.istemci;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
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

    @Test
    void guvenliModdaYontemZorunlu() {
        assertThrows(IllegalArgumentException.class,
                () -> new ClientConnection("127.0.0.1", 1, "A", true, null, new KayitListener()));
    }
}
