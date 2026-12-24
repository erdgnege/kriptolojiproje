package proje.sunucu;

import java.util.ArrayList;
import java.util.List;

/**
 * Bağlı iki istemciyi tutar ve birinden geleni diğerine verir (Ege).
 * Birden fazla thread aynı anda eriştiği için metotlar synchronized.
 */
public class MessageRouter {
    public static final int MAX_CLIENTS = 2;

    private final List<ClientSession> sessions = new ArrayList<>();

    /** Yer yoksa veya ad kullanılıyorsa hata metni, kabul edildiyse null döner. */
    public synchronized String register(ClientSession s) {
        if (sessions.size() >= MAX_CLIENTS) {
            return "Sunucu dolu: en fazla " + MAX_CLIENTS + " istemci bağlanabilir";
        }
        for (ClientSession other : sessions) {
            if (other.name().equals(s.name())) {
                return "Bu ad zaten kullanılıyor: " + s.name();
            }
        }
        sessions.add(s);
        return null;
    }

    public synchronized void unregister(ClientSession s) {
        sessions.remove(s);
    }

    /** Diğer istemci; bağlı değilse null. */
    public synchronized ClientSession peerOf(ClientSession s) {
        for (ClientSession other : sessions) {
            if (other != s) return other;
        }
        return null;
    }
}
