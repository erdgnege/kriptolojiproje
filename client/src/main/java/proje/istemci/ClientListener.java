package proje.istemci;

import java.nio.file.Path;

/** Bağlantıdan arayüze haber verir (Mert). Metotlar ağ thread'inden çağrılır. */
public interface ClientListener {
    void onStatus(String message);

    void onText(String text);

    void onFile(Path savedFile);

    void onAck(int messageId);

    void onError(String message);
}
