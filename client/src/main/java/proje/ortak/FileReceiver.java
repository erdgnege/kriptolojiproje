package proje.ortak;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

/**
 * Çözülmüş dosya paketlerini birleştirir (Muhammet).
 *
 * Parçaların sırasını, toplam boyutu ve SHA-256 özetini kontrol eder.
 * Bir şey tutmazsa yarım dosyayı siler ve IOException fırlatır.
 * Dosya önce geçici bir ".part" dosyasına yazılır, doğrulanınca asıl adını alır.
 */
public final class FileReceiver {
    private final Path targetDir;

    private String fileName;
    private long expectedSize;
    private String expectedSha;
    private Path tempFile;
    private OutputStream out;
    private MessageDigest digest;
    private long received;
    private int nextSeq;

    public FileReceiver(Path targetDir) {
        this.targetDir = targetDir;
    }

    /** FILE_START verisini (dosyaAdı|boyut|sha256Hex) okur ve geçici dosyayı açar. */
    public void start(byte[] payload) throws IOException {
        abort(); // önceki yarım aktarım varsa temizle
        String text = new String(payload, StandardCharsets.UTF_8);
        int p2 = text.lastIndexOf('|');
        int p1 = p2 > 0 ? text.lastIndexOf('|', p2 - 1) : -1;
        if (p1 <= 0) {
            throw new IOException("FILE_START verisi hatalı");
        }
        try {
            expectedSize = Long.parseLong(text.substring(p1 + 1, p2));
        } catch (NumberFormatException e) {
            throw new IOException("Dosya boyutu hatalı", e);
        }
        expectedSha = text.substring(p2 + 1).toLowerCase();
        if (expectedSize < 0 || expectedSha.length() != 64) {
            throw new IOException("FILE_START verisi hatalı");
        }
        fileName = cleanName(text.substring(0, p1));

        Files.createDirectories(targetDir);
        tempFile = Files.createTempFile(targetDir, "alinan_", ".part");
        out = Files.newOutputStream(tempFile);
        digest = FileSender.sha256();
        received = 0;
        nextSeq = 0;
    }

    /** FILE_CHUNK verisini (4 bayt sıra no + veri) dosyaya ekler. */
    public void chunk(byte[] payload) throws IOException {
        if (out == null) {
            throw new IOException("FILE_START gelmeden dosya parçası geldi");
        }
        if (payload.length < 4) {
            failAndThrow("Dosya parçası çok kısa");
        }
        int seq = ByteBuffer.wrap(payload, 0, 4).getInt();
        if (seq != nextSeq) {
            failAndThrow("Parça sırası hatalı: beklenen " + nextSeq + ", gelen " + seq);
        }
        int len = payload.length - 4;
        if (len > FileSender.CHUNK_SIZE || received + len > expectedSize) {
            failAndThrow("Dosya beklenenden büyük");
        }
        try {
            out.write(payload, 4, len);
        } catch (IOException e) {
            abort();
            throw e;
        }
        digest.update(payload, 4, len);
        received += len;
        nextSeq++;
    }

    /** Boyut ve SHA-256 tutmazsa IOException fırlatır. Başarılıysa kaydedilen dosyanın yolunu döndürür. */
    public Path finish() throws IOException {
        if (out == null) {
            throw new IOException("FILE_START gelmeden FILE_END geldi");
        }
        out.close();
        out = null;
        if (received != expectedSize) {
            failAndThrow("Dosya boyutu tutmuyor: beklenen " + expectedSize + ", gelen " + received);
        }
        String actual = HexFormat.of().formatHex(digest.digest());
        if (!actual.equals(expectedSha)) {
            failAndThrow("SHA-256 özeti tutmuyor, dosya bozuk");
        }
        Path target = uniqueTarget(fileName);
        Files.move(tempFile, target);
        tempFile = null;
        return target;
    }

    /** Yarım kalan aktarımı iptal eder ve geçici dosyayı siler. */
    public void abort() {
        if (out != null) {
            try {
                out.close();
            } catch (IOException ignored) {
                // zaten siliniyor
            }
            out = null;
        }
        if (tempFile != null) {
            try {
                Files.deleteIfExists(tempFile);
            } catch (IOException ignored) {
                // silinemezse yapacak bir şey yok
            }
            tempFile = null;
        }
    }

    private void failAndThrow(String message) throws IOException {
        abort();
        throw new IOException(message);
    }

    /** Klasör yollarını atar, yalnızca son parçayı bırakır. */
    static String cleanName(String raw) {
        String name = raw.replace('\\', '/');
        name = name.substring(name.lastIndexOf('/') + 1).trim();
        if (name.isEmpty() || name.equals(".") || name.equals("..")) {
            name = "dosya.pdf";
        }
        return name;
    }

    /** Aynı adda dosya varsa üzerine yazmaz: "rapor (1).pdf", "rapor (2).pdf" ... */
    private Path uniqueTarget(String name) {
        Path candidate = targetDir.resolve(name);
        if (!Files.exists(candidate)) {
            return candidate;
        }
        int dot = name.lastIndexOf('.');
        String base = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        for (int i = 1; ; i++) {
            candidate = targetDir.resolve(base + " (" + i + ")" + ext);
            if (!Files.exists(candidate)) {
                return candidate;
            }
        }
    }
}