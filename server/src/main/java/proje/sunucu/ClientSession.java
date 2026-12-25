package proje.sunucu;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.HexFormat;
import proje.ortak.AesGcm;
import proje.ortak.FileReceiver;
import proje.ortak.KeyExchange;
import proje.ortak.KeyExchangeMethod;
import proje.ortak.Packet;
import proje.ortak.PacketProtocol;
import proje.ortak.PacketType;

/**
 * Sunucu tarafında tek bir istemcinin oturumu (Ege).
 * Akış: HELLO -> (güvenli modda KEX_SERVER / KEX_CLIENT) -> READY -> paket döngüsü.
 *
 * Güvenli modda sunucu veriyi gönderenin anahtarıyla çözer, ekrana yazar veya kaydeder,
 * sonra alıcının anahtarıyla yeniden şifreleyip iletir. Bu yüzden şifreleme uçtan uca değil,
 * her istemci ile sunucu arasındadır.
 */
public class ClientSession {
    private static final byte[] EMPTY = new byte[0];
    /** Sunucuya gelen dosyaların kaydedildiği klasör. */
    static final Path RECEIVED_DIR = Path.of("received_files", "sunucu");

    private final Socket socket;
    private final MessageRouter router;
    private DataInputStream in;
    private DataOutputStream out;

    private String name = "?";
    private boolean secure;
    private KeyExchangeMethod method;
    /** Güvenli modda bu istemciyle paylaşılan 16 baytlık AES anahtarı. Asla yazdırılmaz. */
    private byte[] sessionKey;
    /** Bu istemciden gelen dosyayı birleştirir (Muhammet'in sınıfı). */
    private final FileReceiver fileReceiver;

    public ClientSession(Socket socket, MessageRouter router) {
        this(socket, router, RECEIVED_DIR);
    }

    /** Testler dosyaları geçici bir klasöre kaydetmek için bu yapıcıyı kullanır. */
    public ClientSession(Socket socket, MessageRouter router, Path receivedDir) {
        this.socket = socket;
        this.router = router;
        this.fileReceiver = new FileReceiver(receivedDir);
    }

    public String name() {
        return name;
    }

    public boolean secure() {
        return secure;
    }

    /** Oturumun thread'inde çalışır; bağlantı kapanınca döner. */
    public void run() {
        boolean registered = false;
        try {
            in = new DataInputStream(socket.getInputStream());
            out = new DataOutputStream(socket.getOutputStream());

            readHello();
            String rejection = router.register(this);
            if (rejection != null) {
                sendError(rejection);
                return;
            }
            registered = true;

            if (secure) {
                exchangeKey();
            }
            send(new Packet(PacketType.READY, 0, EMPTY));
            Log.info(name + " bağlandı (" + (secure ? "güvenli, " + method : "güvensiz") + ")");

            while (true) {
                handle(PacketProtocol.read(in));
            }
        } catch (EOFException e) {
            // İstemci bağlantıyı düzgünce kapattı
        } catch (ProtocolException e) {
            Log.info(name + ": " + e.getMessage());
            sendError(e.getMessage());
        } catch (IOException e) {
            Log.info(name + " bağlantısı koptu: " + e.getMessage());
        } catch (Exception e) {
            Log.info(name + " için beklenmeyen hata: " + e);
            sendError("Sunucuda hata oluştu");
        } finally {
            fileReceiver.abort();
            if (registered) {
                router.unregister(this);
                Log.info(name + " ayrıldı");
            }
            close();
        }
    }

    /** HELLO verisi: ad|GUVENLI|YÖNTEM veya ad|GUVENSIZ|YOK */
    private void readHello() throws IOException, ProtocolException {
        Packet p = readPacket();
        if (p.type() != PacketType.HELLO) {
            throw new ProtocolException("İlk paket HELLO olmalı");
        }
        String[] parts = new String(p.payload(), StandardCharsets.UTF_8).split("\\|", -1);
        if (parts.length != 3 || parts[0].isBlank()) {
            throw new ProtocolException("HELLO verisi hatalı");
        }
        name = parts[0].trim();
        switch (parts[1]) {
            case "GUVENSIZ" -> secure = false;
            case "GUVENLI" -> {
                secure = true;
                try {
                    method = KeyExchangeMethod.valueOf(parts[2]);
                } catch (IllegalArgumentException e) {
                    throw new ProtocolException("Bilinmeyen anahtar yöntemi: " + parts[2]);
                }
            }
            default -> throw new ProtocolException("Bilinmeyen mod: " + parts[1]);
        }
    }

    /** Sunucu anahtar çiftini üretir, açık anahtarı gönderir, istemcinin cevabından AES anahtarını bulur. */
    private void exchangeKey() throws Exception {
        KeyExchange kex = method.create();
        KeyPair keys = kex.generateKeyPair();
        byte[] serverPublic = keys.getPublic().getEncoded();
        send(new Packet(PacketType.KEX_SERVER, 0, serverPublic));

        Packet reply = readPacket();
        if (reply.type() != PacketType.KEX_CLIENT) {
            throw new ProtocolException("KEX_CLIENT bekleniyordu");
        }
        sessionKey = kex.serverFinish(keys, reply.payload());
        Log.info(name + ": " + method + " anahtar değişimi tamam (giden " + serverPublic.length
                + " bayt, gelen " + reply.payload().length + " bayt)");
    }

    /** Bağlantı kurulduktan sonra gelen her paket. */
    private void handle(Packet p) throws IOException {
        ClientSession peer = router.peerOf(this);
        switch (p.type()) {
            case TEXT, FILE_START, FILE_CHUNK, FILE_END -> forwardData(p, peer);
            case ACK -> {
                if (peer != null) peer.send(p);
            }
            default -> sendError("Beklenmeyen paket: " + p.type());
        }
    }

    /** Metin ve dosya paketleri: çöz, göster veya kaydet, yeniden şifrele, ilet. */
    private void forwardData(Packet p, ClientSession peer) throws IOException {
        if (peer == null) {
            sendError("Karşı istemci bağlı değil");
            if (p.type() != PacketType.TEXT) fileReceiver.abort();
            return;
        }

        // 1) Gönderenin anahtarıyla çöz (güvensiz modda veri zaten açık)
        byte[] plain;
        if (secure) {
            try {
                plain = AesGcm.decrypt(sessionKey, p.payload());
            } catch (GeneralSecurityException e) {
                // GCM etiketi tutmadı: veri bozuk veya yanlış anahtarla şifrelenmiş. İletilmez.
                Log.info(name + ": şifre çözülemedi, paket iletilmedi");
                sendError("Şifre çözülemedi, mesaj iletilmedi");
                return;
            }
            if (p.type() == PacketType.TEXT) {
                Log.info(name + " -> sunucu, şifreli (" + p.payload().length + " bayt, ilk 16 bayt "
                        + hexStart(p.payload()) + ")");
            }
        } else {
            plain = p.payload();
        }

        // 2) Sunucuda göster veya kaydet
        if (p.type() == PacketType.TEXT) {
            Log.info(name + " -> " + peer.name + " [" + p.messageId() + "]: "
                    + new String(plain, StandardCharsets.UTF_8));
        } else if (!saveFilePart(p.type(), plain)) {
            return;
        }

        // 3) Alıcının anahtarıyla yeniden şifrele ve aynı mesaj numarasıyla ilet
        byte[] outgoing;
        try {
            outgoing = peer.secure ? AesGcm.encrypt(peer.sessionKey, plain) : plain;
        } catch (GeneralSecurityException e) {
            sendError("Sunucu mesajı yeniden şifreleyemedi");
            return;
        }
        peer.send(new Packet(p.type(), p.messageId(), outgoing));
    }

    /** Dosya parçasını sunucunun kopyasına ekler. Hata olursa gönderene bildirir ve false döner. */
    private boolean saveFilePart(PacketType type, byte[] plain) {
        try {
            switch (type) {
                case FILE_START -> {
                    fileReceiver.start(plain);
                    String header = new String(plain, StandardCharsets.UTF_8);
                    Log.info(name + " dosya gönderiyor: " + header.substring(0, header.indexOf('|')));
                }
                case FILE_CHUNK -> fileReceiver.chunk(plain);
                case FILE_END -> Log.info(name + " dosyası sunucuya kaydedildi: " + fileReceiver.finish());
                default -> throw new IllegalStateException();
            }
            return true;
        } catch (IOException e) {
            Log.info(name + ": dosya alınamadı: " + e.getMessage());
            sendError("Dosya sunucuda doğrulanamadı: " + e.getMessage());
            return false;
        }
    }

    /** Bir oturuma iki thread yazabilir (kendi thread'i ve karşı oturum); PacketProtocol.write bunu kilitler. */
    void send(Packet p) throws IOException {
        PacketProtocol.write(out, p);
    }

    private Packet readPacket() throws IOException, ProtocolException {
        try {
            return PacketProtocol.read(in);
        } catch (IllegalArgumentException e) {
            throw new ProtocolException(e.getMessage());
        }
    }

    private void sendError(String message) {
        try {
            if (out != null) send(new Packet(PacketType.ERROR, 0, message.getBytes(StandardCharsets.UTF_8)));
        } catch (IOException ignored) {
            // Bağlantı zaten kopmuşsa hata gönderilemez
        }
    }

    private static String hexStart(byte[] data) {
        return HexFormat.of().formatHex(data, 0, Math.min(16, data.length));
    }

    private void close() {
        try {
            socket.close();
        } catch (IOException ignored) {
            // Kapatırken oluşan hata önemsiz
        }
    }

    /** Protokole uymayan istemci: hata gönderilir ve bağlantı kapatılır. */
    private static final class ProtocolException extends Exception {
        private static final long serialVersionUID = 1L;

        ProtocolException(String message) {
            super(message);
        }
    }
}
