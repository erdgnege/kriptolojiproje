package proje.istemci;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.concurrent.atomic.AtomicInteger;
import proje.ortak.AesGcm;
import proje.ortak.KeyExchange;
import proje.ortak.KeyExchangeMethod;
import proje.ortak.Packet;
import proje.ortak.PacketProtocol;
import proje.ortak.PacketType;

/**
 * İstemcinin sunucuyla bağlantısı (Mert).
 * Akış: HELLO -> (güvenli modda KEX_SERVER / KEX_CLIENT) -> READY -> dinleme thread'i.
 */
public class ClientConnection implements AutoCloseable {
    private static final byte[] EMPTY = new byte[0];

    private final String host;
    private final int port;
    private final String name;
    private final boolean secure;
    private final KeyExchangeMethod method;
    private final ClientListener listener;

    /** Mesaj numaraları 1'den başlar. */
    private final AtomicInteger nextId = new AtomicInteger(1);

    private Socket socket;
    private DataInputStream in;
    private DataOutputStream out;
    /** Güvenli modda paylaşılan 16 baytlık AES anahtarı. Asla loglanmaz. */
    private byte[] sessionKey;
    private Thread readerThread;
    private volatile boolean closing;

    /** Güvensiz modda (secure=false) method null olur. */
    public ClientConnection(String host, int port, String name, boolean secure,
                            KeyExchangeMethod method, ClientListener listener) {
        if (secure && method == null) {
            throw new IllegalArgumentException("Güvenli modda anahtar değişim yöntemi seçilmelidir");
        }
        this.host = host;
        this.port = port;
        this.name = name;
        this.secure = secure;
        this.method = method;
        this.listener = listener;
    }

    /** READY paketi gelince döner. */
    public void connect() throws Exception {
        socket = new Socket(host, port);
        try {
            in = new DataInputStream(socket.getInputStream());
            out = new DataOutputStream(socket.getOutputStream());

            String hello = name + "|" + (secure ? "GUVENLI" : "GUVENSIZ") + "|"
                    + (secure ? method.name() : "YOK");
            send(new Packet(PacketType.HELLO, 0, hello.getBytes(StandardCharsets.UTF_8)));

            if (secure) {
                Packet kex = expect(PacketType.KEX_SERVER);
                KeyExchange.ClientResult result = method.create().clientExchange(kex.payload());
                sessionKey = result.aesKey();
                send(new Packet(PacketType.KEX_CLIENT, 0, result.message()));
            }

            expect(PacketType.READY);
        } catch (Exception e) {
            closeSocket();
            throw e;
        }

        readerThread = new Thread(this::listen, "istemci-dinleyici-" + name);
        readerThread.setDaemon(true);
        readerThread.start();
        listener.onStatus("Sunucuya bağlanıldı (" + (secure ? "güvenli, " + method : "güvensiz") + ")");
    }

    /** Beklenen paketi okur; ERROR, başka paket veya EOF gelirse IOException fırlatır. */
    private Packet expect(PacketType expected) throws IOException {
        Packet p;
        try {
            p = PacketProtocol.read(in);
        } catch (EOFException e) {
            throw new IOException("Sunucu bağlantıyı kapattı (" + expected + " bekleniyordu)", e);
        } catch (IllegalArgumentException e) {
            throw new IOException("Sunucudan geçersiz paket geldi: " + e.getMessage(), e);
        }
        if (p.type() == PacketType.ERROR) {
            throw new IOException(new String(p.payload(), StandardCharsets.UTF_8));
        }
        if (p.type() != expected) {
            throw new IOException("Beklenmeyen paket: " + p.type() + " (" + expected + " bekleniyordu)");
        }
        return p;
    }

    /** Dinleme thread'i: sunucudan gelen paketleri listener'a iletir. */
    private void listen() {
        try {
            while (!closing) {
                Packet p = PacketProtocol.read(in);
                if (secure && p.type().encrypted()) {
                    try {
                        p = new Packet(p.type(), p.messageId(), AesGcm.decrypt(sessionKey, p.payload()));
                    } catch (GeneralSecurityException e) {
                        // Bozuk/sahte veri: metin gösterilmez ve ACK gönderilmez
                        listener.onError("Şifre çözülemedi");
                        continue;
                    }
                }
                switch (p.type()) {
                    case TEXT -> {
                        listener.onText(new String(p.payload(), StandardCharsets.UTF_8));
                        send(new Packet(PacketType.ACK, p.messageId(), EMPTY));
                    }
                    case ACK -> listener.onAck(p.messageId());
                    case ERROR -> listener.onError(new String(p.payload(), StandardCharsets.UTF_8));
                    case FILE_START, FILE_CHUNK, FILE_END -> {
                        // Gün 3'te FileReceiver'a bağlanacak; şimdilik yok sayılır
                    }
                    default -> {
                        // Bağlantı kurulduktan sonra HELLO/KEX/READY beklenmez; yok sayılır
                    }
                }
            }
        } catch (IOException e) {
            if (!closing) {
                listener.onError("Sunucuyla bağlantı koptu");
            }
        } catch (IllegalArgumentException e) {
            if (!closing) {
                listener.onError("Sunucudan geçersiz paket geldi");
            }
        } finally {
            close();
        }
    }

    /** Gönderilen mesajın numarasını döndürür. */
    public int sendText(String text) throws Exception {
        if (out == null || closing) {
            throw new IllegalStateException("Bağlantı açık değil");
        }
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        byte[] payload = secure ? AesGcm.encrypt(sessionKey, bytes) : bytes;
        int id = nextId.getAndIncrement();
        send(new Packet(PacketType.TEXT, id, payload));
        return id;
    }

    public int sendPdf(Path pdf) throws Exception {
        throw new UnsupportedOperationException("Gün 3'te yazılacak");
    }

    private void send(Packet p) throws IOException {
        PacketProtocol.write(out, p);
    }

    @Override
    public void close() {
        synchronized (this) {
            if (closing) return;
            closing = true;
        }
        closeSocket();
        Thread t = readerThread;
        if (t != null && t != Thread.currentThread()) {
            t.interrupt();
        }
    }

    private void closeSocket() {
        Socket s = socket;
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
                // Kapatırken oluşan hata önemsiz
            }
        }
    }
}
