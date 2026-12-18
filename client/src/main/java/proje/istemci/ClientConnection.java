package proje.istemci;

import java.nio.file.Path;
import proje.ortak.KeyExchangeMethod;

/** İstemcinin sunucuyla bağlantısı (Mert). */
public class ClientConnection implements AutoCloseable {

    /** Güvensiz modda (secure=false) method null olur. */
    public ClientConnection(String host, int port, String name, boolean secure,
                            KeyExchangeMethod method, ClientListener listener) {
    }

    /** READY paketi gelince döner. */
    public void connect() throws Exception {
        throw new UnsupportedOperationException("Mert yazacak");
    }

    /** Gönderilen mesajın numarasını döndürür. */
    public int sendText(String text) throws Exception {
        throw new UnsupportedOperationException("Mert yazacak");
    }

    public int sendPdf(Path pdf) throws Exception {
        throw new UnsupportedOperationException("Mert yazacak");
    }

    @Override
    public void close() {
    }
}
