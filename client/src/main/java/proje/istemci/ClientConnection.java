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
import proje.ortak.FileReceiver;
import proje.ortak.FileSender;
import proje.ortak.KeyExchange;
import proje.ortak.KeyExchangeMethod;
import proje.ortak.Packet;
import proje.ortak.PacketProtocol;
import proje.ortak.PacketType;

/**
 * İstemcinin sunucuyla bağlantısı (Mert).
 * Akış: HELLO -> (güvenli modda KEX_SERVER / KEX_CLIENT) -> READY -> dinleme thread'i.
 * Gelen dosyalar received_files/&lt;istemci adı&gt; klasörüne kaydedilir.
 */
public class ClientConnection implements AutoCloseable {
    private static final byte[] EMPTY = new byte[0];

    private final String host;
    private final int port;
    private final String name;
    private final boolean secure;
    private final KeyExchangeMethod method;
    private final ClientListener listener;

    /** Mesaj numaraları 1'den başlar; metin ve dosyalar aynı sayaçtan numara alır. */
    private final AtomicInteger nextId = new AtomicInteger(1);
    /** Aynı anda iki dosya gönderilirse parçaları karışmasın diye. */
    private final Object fileSendLock = new Object();

    private Socket socket;
    private DataInputStream in;
    private DataOutputStream out;
    /** Güvenli modda paylaşılan 16 baytlık AES anahtarı. Asla loglanmaz. */
    private byte[] sessionKey;
    private Thread readerThread;
    private volatile boolean closing;

    // Dosya alma durumu: yalnızca dinleme thread'i kullanır
    private FileReceiver fileReceiver;
    /** Şu an alınan dosyanın mesaj numarası; alım yoksa null. */
    private Integer activeFileId;
    /** Hata nedeniyle iptal edilen dosya: kalan parçaları sessizce atılır (her parça için hata yağmasın). */
    private Integer droppedFileId;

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
                boolean filePacket = isFilePacket(p.type());

                // İptal edilmiş dosyanın kalan parçaları: çözmeye bile uğraşmadan at
                if (filePacket && p.type() != PacketType.FILE_START
                        && droppedFileId != null && droppedFileId == p.messageId()) {
                    continue;
                }

                if (secure && p.type().encrypted()) {
                    try {
                        p = new Packet(p.type(), p.messageId(), AesGcm.decrypt(sessionKey, p.payload()));
                    } catch (GeneralSecurityException e) {
                        // Bozuk/sahte veri: içerik kullanılmaz ve ACK gönderilmez
                        if (filePacket) {
                            dropFile(p.messageId());
                        }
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
                        Path saved = handleFilePacket(p);
                        if (saved != null) {
                            listener.onFile(saved);
                            send(new Packet(PacketType.ACK, p.messageId(), EMPTY));
                        }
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
            resetFileState(); // yarım kalan .part dosyası silinir
            close();
        }
    }

    /**
     * Çözülmüş dosya paketini FileReceiver'a verir.
     * Dosya tamamlanıp doğrulandıysa kaydedilen yolu, aksi hâlde null döndürür.
     * Hata olursa durum temizlenir, listener'a bildirilir ve null döner (ACK gönderilmez).
     */
    private Path handleFilePacket(Packet p) {
        int id = p.messageId();
        try {
            switch (p.type()) {
                case FILE_START -> {
                    droppedFileId = null;
                    receiver().start(p.payload()); // önceki yarım alım varsa start() siler
                    activeFileId = id;
                    return null;
                }
                case FILE_CHUNK -> {
                    if (!checkActive(id, "parçası")) return null;
                    receiver().chunk(p.payload());
                    return null;
                }
                case FILE_END -> {
                    if (!checkActive(id, "sonu")) return null;
                    Path saved = receiver().finish();
                    activeFileId = null;
                    return saved;
                }
                default -> throw new IllegalStateException("Dosya paketi değil: " + p.type());
            }
        } catch (IOException | RuntimeException e) {
            dropFile(id);
            listener.onError("Dosya alınamadı: " + describe(e));
            return null;
        }
    }

    /** FILE_START gelmediyse veya numara farklıysa hatayı bildirir ve false döner. */
    private boolean checkActive(int id, String what) {
        if (activeFileId == null) {
            dropFile(id);
            listener.onError("Dosya alınamadı: FILE_START gelmeden dosya " + what + " geldi");
            return false;
        }
        if (activeFileId != id) {
            int expected = activeFileId;
            dropFile(id);
            listener.onError("Dosya alınamadı: dosya " + what + " başka bir mesaja ait (beklenen "
                    + expected + ", gelen " + id + ")");
            return false;
        }
        return true;
    }

    private FileReceiver receiver() {
        if (fileReceiver == null) {
            fileReceiver = new FileReceiver(Path.of("received_files", safeDirName(name)));
        }
        return fileReceiver;
    }

    /** Yarım alımı siler ve bu numaralı dosyanın kalan parçalarını yok saymak üzere işaretler. */
    private void dropFile(int id) {
        resetFileState();
        droppedFileId = id;
    }

    private void resetFileState() {
        if (fileReceiver != null) {
            fileReceiver.abort();
        }
        activeFileId = null;
    }

    /** Gönderilen mesajın numarasını döndürür. */
    public int sendText(String text) throws Exception {
        ensureOpen();
        int id = nextId.getAndIncrement();
        sendData(new Packet(PacketType.TEXT, id, text.getBytes(StandardCharsets.UTF_8)));
        return id;
    }

    /**
     * PDF'i FILE_START, FILE_CHUNK..., FILE_END paketleriyle gönderir; hepsi aynı mesaj numarasını taşır.
     * Dosya yoksa veya PDF değilse FileSender'ın IOException'ı aynen fırlatılır.
     */
    public int sendPdf(Path pdf) throws Exception {
        ensureOpen();
        synchronized (fileSendLock) {
            int id = nextId.getAndIncrement();
            FileSender.send(pdf, id, this::sendData);
            return id;
        }
    }

    /** Güvenli modda şifrelenmesi gereken tipleri AES-GCM ile şifreleyip gönderir. */
    private void sendData(Packet p) throws IOException, GeneralSecurityException {
        if (secure && p.type().encrypted()) {
            p = new Packet(p.type(), p.messageId(), AesGcm.encrypt(sessionKey, p.payload()));
        }
        send(p);
    }

    private void ensureOpen() {
        if (out == null || closing) {
            throw new IllegalStateException("Bağlantı açık değil");
        }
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

    private static boolean isFilePacket(PacketType t) {
        return t == PacketType.FILE_START || t == PacketType.FILE_CHUNK || t == PacketType.FILE_END;
    }

    /** Ad klasör adı olarak kullanılır: yol ayırıcıları ve ".." ile klasör dışına çıkılmasın. */
    private static String safeDirName(String raw) {
        String s = raw == null ? "" : raw.replaceAll("[\\\\/:*?\"<>|]", "_").trim();
        return s.isEmpty() || s.equals(".") || s.equals("..") ? "istemci" : s;
    }

    private static String describe(Exception e) {
        String m = e.getMessage();
        return m == null || m.isBlank() ? e.getClass().getSimpleName() : m;
    }
}
