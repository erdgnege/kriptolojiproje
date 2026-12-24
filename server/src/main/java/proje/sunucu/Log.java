package proje.sunucu;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

/** Sunucu konsoluna saatli satır yazar. */
final class Log {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    private Log() {}

    static synchronized void info(String message) {
        System.out.println("[" + LocalTime.now().format(TIME) + "] " + message);
    }
}
