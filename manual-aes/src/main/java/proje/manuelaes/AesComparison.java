package proje.manuelaes;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Manuel AES ile Java'nın kendi AES'ini (javax.crypto) aynı anahtar ve metinle
 * karşılaştırır (Muhammet). Kütüphane yalnızca bu araçta, karşılaştırma için kullanılır;
 * ManualAes sınıfı kütüphanesizdir.
 *
 * Çalıştırma (önce mvn -q -pl manual-aes compile):
 *   java -cp manual-aes/target/classes proje.manuelaes.AesComparison
 */
public final class AesComparison {

    private static final HexFormat HEX = HexFormat.of();

    private AesComparison() {}

    public static void main(String[] args) throws Exception {
        byte[] key = HEX.parseHex("2b7e151628aed2a6abf7158809cf4f3c");
        byte[] iv = HEX.parseHex("000102030405060708090a0b0c0d0e0f");
        byte[] block = HEX.parseHex("6bc1bee22e409f96e93d7e117393172a");
        byte[] text = "Merhaba KTU, bu mesaj AES-128 ile şifreleniyor.".getBytes(StandardCharsets.UTF_8);
        SecretKeySpec k = new SecretKeySpec(key, "AES");

        System.out.println("Anahtar : " + HEX.formatHex(key));
        System.out.println("IV (CBC): " + HEX.formatHex(iv));
        System.out.println("Metin   : \"" + new String(text, StandardCharsets.UTF_8) + "\" (" + text.length + " bayt)");
        System.out.println();

        // 1) Tek blok
        Cipher ecbNo = Cipher.getInstance("AES/ECB/NoPadding");
        ecbNo.init(Cipher.ENCRYPT_MODE, k);
        byte[] libBlock = ecbNo.doFinal(block);
        byte[] manBlock = ManualAes.encryptBlock(key, block);
        print("1) Tek blok (16 bayt)", manBlock, libBlock,
                "İki taraf da aynı AES blok fonksiyonunu çalıştırır.");

        // 2) ECB + PKCS#7
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");
        ecb.init(Cipher.ENCRYPT_MODE, k);
        print("2) ECB, PKCS#7 dolgu", ManualAes.encryptEcb(key, text), ecb.doFinal(text),
                "Java'daki PKCS5Padding adı 16 baytlık blokta PKCS#7 ile aynı dolguyu yapar.");

        // 3) CBC + PKCS#7
        Cipher cbc = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cbc.init(Cipher.ENCRYPT_MODE, k, new IvParameterSpec(iv));
        print("3) CBC, PKCS#7 dolgu", ManualAes.encryptCbc(key, iv, text), cbc.doFinal(text),
                "Aynı IV verildiği için sonuç aynıdır; IV değişirse şifreli metin tamamen değişir.");

        // 4) Dolgusuz: tam 32 bayt girdi
        byte[] twoBlocks = Arrays.copyOf(block, 32);
        System.arraycopy(block, 0, twoBlocks, 16, 16);
        Cipher ecbNo2 = Cipher.getInstance("AES/ECB/NoPadding");
        ecbNo2.init(Cipher.ENCRYPT_MODE, k);
        byte[] libNoPad = ecbNo2.doFinal(twoBlocks);
        byte[] manPadded = ManualAes.encryptEcb(key, twoBlocks);
        System.out.println("4) Dolgusuz ECB (32 baytlık girdi, iki blok aynı)");
        System.out.println("   Manuel (PKCS#7): " + HEX.formatHex(manPadded) + " (" + manPadded.length + " bayt)");
        System.out.println("   Kütüphane      : " + HEX.formatHex(libNoPad) + " (" + libNoPad.length + " bayt)");
        boolean prefix = Arrays.equals(Arrays.copyOf(manPadded, 32), libNoPad);
        System.out.println("   Sonuç: " + (prefix ? "İlk 32 bayt aynı, uzunluk FARKLI." : "FARKLI"));
        System.out.println("   Neden: Manuel sürüm PKCS#7 kullanır; girdi 16'nın katı olduğu için sona 16 tane 0x10");
        System.out.println("   içeren tam bir blok daha ekler. Dolgusuz modda bu blok yoktur. Ayrıca ECB'de aynı");
        System.out.println("   iki düz blok aynı iki şifreli blok verir: ECB'nin desen sızdırma zayıflığı.");
        System.out.println();

        // 5) GCM
        byte[] nonce = HEX.parseHex("cafebabefacedbaddecaf888");
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, k, new GCMParameterSpec(128, nonce));
        byte[] libGcm = gcm.doFinal(text);
        // GCM'in şifreleme kısmı CTR modudur: ilk sayaç bloğu IV || 00000002.
        byte[] counter = Arrays.copyOf(nonce, 16);
        counter[15] = 2;
        byte[] keystream = ManualAes.encryptBlock(key, counter);
        byte[] manFirst = new byte[16];
        for (int i = 0; i < 16; i++) {
            manFirst[i] = (byte) (text[i] ^ keystream[i]);
        }
        System.out.println("5) GCM (12 bayt IV: " + HEX.formatHex(nonce) + ")");
        System.out.println("   Kütüphane     : " + HEX.formatHex(libGcm) + " (" + libGcm.length + " bayt)");
        System.out.println("   Manuel ECB    : " + HEX.formatHex(ManualAes.encryptEcb(key, text)));
        System.out.println("   Manuel CTR ilk blok: " + HEX.formatHex(manFirst));
        System.out.println("   Kütüphane ilk blok : " + HEX.formatHex(Arrays.copyOf(libGcm, 16)));
        System.out.println("   Sonuç: Tam çıktı FARKLI; ilk blok manuel CTR ile "
                + (Arrays.equals(manFirst, Arrays.copyOf(libGcm, 16)) ? "AYNI." : "farklı."));
        System.out.println("   Neden: GCM dolgu kullanmaz (çıktı metin boyu + 16 bayt etiket), blokları CTR modunda");
        System.out.println("   sayaç şifreleyip XOR'lar ve sonuna GHASH ile hesaplanan 16 baytlık doğrulama etiketi ekler.");
        System.out.println("   Manuel kodda GCM yok; ama aynı AES blok fonksiyonuyla sayaç bloğu şifrelenince ilk blok tutar.");
    }

    private static void print(String title, byte[] manual, byte[] library, String why) {
        boolean same = Arrays.equals(manual, library);
        System.out.println(title);
        System.out.println("   Manuel   : " + HEX.formatHex(manual));
        System.out.println("   Kütüphane: " + HEX.formatHex(library));
        System.out.println("   Sonuç: " + (same ? "AYNI" : "FARKLI") + ". " + why);
        System.out.println();
    }
}