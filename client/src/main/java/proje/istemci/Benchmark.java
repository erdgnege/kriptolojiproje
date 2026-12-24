package proje.istemci;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import proje.ortak.KeyExchange;
import proje.ortak.KeyExchangeMethod;

/**
 * Dört anahtar değişim yönteminin süre ve paket boyutu ölçümü (Mert).
 * Kullanım: java -cp ... proje.istemci.Benchmark [csv_yolu]   (varsayılan: docs/olcumler.csv)
 *
 * Ölçüm kuralları:
 * - Her yöntem için 5 ısınma turu (JIT ve sağlayıcı ilk yükleme etkisi) sonuca katılmaz.
 * - Anahtar üretme: yalnızca generateKeyPair() süresi.
 * - Anahtar değişimi: clientExchange() + serverFinish() süresi. Ağ gecikmesi yoktur;
 *   sunucu açık anahtarının X.509 kodlanması (getEncoded) süreye dahil EDİLMEZ.
 * - Paket boyutu: KEX_SERVER verisi + KEX_CLIENT verisi + 18 (iki paketin 9'ar baytlık başlığı).
 * Anahtar değerleri hiçbir yerde yazdırılmaz; yalnızca iki tarafın eşitliği kontrol edilir.
 */
public final class Benchmark {
    private static final int WARMUP = 5;
    private static final int ROUNDS = 10;
    private static final int HEADER_BYTES = 9;

    private Benchmark() {}

    /** Tek bir ölçüm turunun sonucu. */
    private record Round(double genMs, double exMs, int serverBytes, int clientBytes) {
        int totalPacketBytes() {
            return serverBytes + clientBytes + 2 * HEADER_BYTES;
        }
    }

    public static void main(String[] args) throws Exception {
        Path csv = args.length > 0 ? Path.of(args[0]) : Path.of("docs", "olcumler.csv");

        List<String> lines = new ArrayList<>();
        lines.add("satir_tipi,yontem,tur,anahtar_uretme_ms,anahtar_degisimi_ms,"
                + "kex_server_veri_bayt,kex_client_veri_bayt,toplam_paket_bayt");
        List<String> summary = new ArrayList<>();

        for (KeyExchangeMethod m : KeyExchangeMethod.values()) {
            KeyExchange kex = m.create();
            for (int i = 0; i < WARMUP; i++) {
                runOnce(kex);
            }
            Round[] rounds = new Round[ROUNDS];
            for (int i = 0; i < ROUNDS; i++) {
                rounds[i] = runOnce(kex);
                Round r = rounds[i];
                lines.add(String.format(Locale.ROOT, "olcum,%s,%d,%.3f,%.3f,%d,%d,%d",
                        m, i + 1, r.genMs(), r.exMs(), r.serverBytes(), r.clientBytes(), r.totalPacketBytes()));
            }
            double avgGen = Arrays.stream(rounds).mapToDouble(Round::genMs).average().orElseThrow();
            double avgEx = Arrays.stream(rounds).mapToDouble(Round::exMs).average().orElseThrow();
            double avgServer = Arrays.stream(rounds).mapToInt(Round::serverBytes).average().orElseThrow();
            double avgClient = Arrays.stream(rounds).mapToInt(Round::clientBytes).average().orElseThrow();
            double avgTotal = Arrays.stream(rounds).mapToInt(Round::totalPacketBytes).average().orElseThrow();
            lines.add(String.format(Locale.ROOT, "ortalama,%s,,%.3f,%.3f,%.1f,%.1f,%.1f",
                    m, avgGen, avgEx, avgServer, avgClient, avgTotal));
            summary.add(String.format(Locale.ROOT, "%-6s | %13.3f | %14.3f | %16.1f | %16.1f | %14.1f",
                    m, avgGen, avgEx, avgServer, avgClient, avgTotal));
        }

        System.out.printf(Locale.ROOT, "Anahtar degisimi olcumu (%d isinma + %d olcum turu, ag gecikmesi haric)%n",
                WARMUP, ROUNDS);
        System.out.println("Yontem | Uretme ort ms | Degisim ort ms | Sunucu->Ist bayt | Ist->Sunucu bayt | Toplam paket B");
        System.out.println("-------+---------------+----------------+------------------+------------------+---------------");
        summary.forEach(System.out::println);
        System.out.println("(Bayt sutunlari veri boyutudur; toplam paket = iki veri + 18 bayt baslik.)");

        writeCsv(csv, lines);
        System.out.println("CSV yazildi: " + csv.toAbsolutePath().normalize());
    }

    private static Round runOnce(KeyExchange kex) throws Exception {
        long t0 = System.nanoTime();
        KeyPair serverKeys = kex.generateKeyPair();
        long t1 = System.nanoTime();

        byte[] serverPub = serverKeys.getPublic().getEncoded(); // süreye dahil değil

        long t2 = System.nanoTime();
        KeyExchange.ClientResult client = kex.clientExchange(serverPub);
        byte[] serverKey = kex.serverFinish(serverKeys, client.message());
        long t3 = System.nanoTime();

        // Doğruluk kontrolü: anahtarlar yazdırılmaz, yalnızca karşılaştırılır
        if (!Arrays.equals(client.aesKey(), serverKey)) {
            throw new IllegalStateException("İki tarafın anahtarı eşleşmedi");
        }
        Arrays.fill(serverKey, (byte) 0);
        Arrays.fill(client.aesKey(), (byte) 0);

        return new Round((t1 - t0) / 1e6, (t3 - t2) / 1e6, serverPub.length, client.message().length);
    }

    private static void writeCsv(Path csv, List<String> lines) throws IOException {
        Path parent = csv.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.write(csv, lines, StandardCharsets.UTF_8);
    }
}
