package proje.sunucu;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import proje.ortak.PacketProtocol;

/** Sunucunun başlangıcı (Ege). Soket sunucusu Gün 2'de eklenecek. */
@SpringBootApplication
public class ServerApplication {
    public static void main(String[] args) {
        SpringApplication.run(ServerApplication.class, args);
        System.out.println("Sunucu iskeleti hazır. Kullanılacak port: " + PacketProtocol.PORT);
    }
}
