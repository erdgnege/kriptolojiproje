package proje.sunucu;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.beans.factory.annotation.Value;
import proje.ortak.PacketProtocol;

/**
 * Sunucunun başlangıcı (Ege).
 * Spring Boot yalnızca uygulamayı başlatır ve ayarları okur; web katmanı yoktur.
 * Asıl iş, ayrı bir thread'de çalışan SocketServer'dadır.
 */
@SpringBootApplication
public class ServerApplication implements CommandLineRunner {

    /** Port değiştirmek için: java -jar server.jar --sunucu.port=6000 */
    @Value("${sunucu.port:" + PacketProtocol.PORT + "}")
    private int port;

    public static void main(String[] args) {
        SpringApplication.run(ServerApplication.class, args);
    }

    @Override
    public void run(String... args) throws Exception {
        SocketServer server = new SocketServer(port);
        // Daemon olmayan thread: main bitse de program kapanmaz, sunucu dinlemeye devam eder
        Thread t = new Thread(server::serve, "sunucu-kabul");
        t.start();
    }
}
