package proje.sunucu;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import proje.ortak.AesGcm;
import proje.ortak.FileReceiver;
import proje.ortak.FileSender;
import proje.ortak.KeyExchange;
import proje.ortak.KeyExchangeMethod;
import proje.ortak.Packet;
import proje.ortak.PacketProtocol;
import proje.ortak.PacketType;

/**
 * Yalnızca testler için: protokolü doğrudan konuşan küçük istemci.
 * Mert'in sendPdf'i gelene kadar sunucunun dosya akışını bununla deniyoruz.
 */
final class HamIstemci implements AutoCloseable {
    private final Socket socket;
    private final DataInputStream in;
    private final DataOutputStream out;
    private final byte[] key;

    /** yontem null ise güvensiz mod. */
    HamIstemci(int port, String ad, KeyExchangeMethod yontem) throws Exception {
        socket = new Socket("127.0.0.1", port);
        socket.setSoTimeout(5000);
        in = new DataInputStream(socket.getInputStream());
        out = new DataOutputStream(socket.getOutputStream());
        String hello = ad + (yontem == null ? "|GUVENSIZ|YOK" : "|GUVENLI|" + yontem.name());
        PacketProtocol.write(out, new Packet(PacketType.HELLO, 0, hello.getBytes(StandardCharsets.UTF_8)));
        if (yontem != null) {
            Packet kex = beklenen(PacketType.KEX_SERVER);
            KeyExchange.ClientResult r = yontem.create().clientExchange(kex.payload());
            key = r.aesKey();
            PacketProtocol.write(out, new Packet(PacketType.KEX_CLIENT, 0, r.message()));
        } else {
            key = null;
        }
        beklenen(PacketType.READY);
    }

    /** Paketi gerekirse şifreleyip gönderir. */
    void gonder(Packet p) throws Exception {
        byte[] veri = key != null && p.type().encrypted() ? AesGcm.encrypt(key, p.payload()) : p.payload();
        PacketProtocol.write(out, new Packet(p.type(), p.messageId(), veri));
    }

    /** Şifreli gibi görünen ama bozuk veri gönderir (sunucunun reddetmesi beklenir). */
    void hamGonder(Packet p) throws IOException {
        PacketProtocol.write(out, p);
    }

    void pdfGonder(Path pdf, int id) throws Exception {
        FileSender.send(pdf, id, this::gonder);
    }

    /** Sonraki paketi okur, şifreliyse çözer. */
    Packet oku() throws Exception {
        Packet p = PacketProtocol.read(in);
        if (key != null && p.type().encrypted()) {
            return new Packet(p.type(), p.messageId(), AesGcm.decrypt(key, p.payload()));
        }
        return p;
    }

    /** Gelen dosya paketlerini birleştirip kaydeder. */
    Path dosyaAl(Path klasor) throws Exception {
        FileReceiver r = new FileReceiver(klasor);
        r.start(beklenen(PacketType.FILE_START).payload());
        while (true) {
            Packet p = oku();
            if (p.type() == PacketType.FILE_CHUNK) r.chunk(p.payload());
            else if (p.type() == PacketType.FILE_END) return r.finish();
            else throw new AssertionError("Beklenmeyen paket: " + p.type());
        }
    }

    Packet beklenen(PacketType tip) throws Exception {
        Packet p = oku();
        if (p.type() != tip) {
            throw new AssertionError(tip + " bekleniyordu, gelen: " + p.type() + " "
                    + new String(p.payload(), StandardCharsets.UTF_8));
        }
        return p;
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}
