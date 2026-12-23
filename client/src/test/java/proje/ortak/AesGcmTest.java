package proje.ortak;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.Test;

class AesGcmTest {
    private static final SecureRandom RANDOM = new SecureRandom();

    private static byte[] anahtar() {
        byte[] k = new byte[16];
        RANDOM.nextBytes(k);
        return k;
    }

    @Test
    void turkceMetinSifreleCozBirebirAyni() throws Exception {
        byte[] key = anahtar();
        byte[] metin = "Merhaba, şifreli dünya! ĞÜŞİÖÇ ğüşıöç".getBytes(StandardCharsets.UTF_8);
        byte[] sifreli = AesGcm.encrypt(key, metin);
        assertEquals(12 + metin.length + 16, sifreli.length);
        assertArrayEquals(metin, AesGcm.decrypt(key, sifreli));
    }

    @Test
    void ayniMetinFarkliIvIleFarkliCiktiVerir() throws Exception {
        byte[] key = anahtar();
        byte[] metin = "aynı metin".getBytes(StandardCharsets.UTF_8);
        byte[] a = AesGcm.encrypt(key, metin);
        byte[] b = AesGcm.encrypt(key, metin);
        assertFalse(Arrays.equals(a, b));
        assertFalse(Arrays.equals(Arrays.copyOf(a, 12), Arrays.copyOf(b, 12)));
    }

    @Test
    void tekBaytDegisinceEtiketHatasi() throws Exception {
        byte[] key = anahtar();
        byte[] sifreli = AesGcm.encrypt(key, "bozulmasın".getBytes(StandardCharsets.UTF_8));
        sifreli[14] ^= 0x01; // şifreli metnin bir bitini çevir
        assertThrows(AEADBadTagException.class, () -> AesGcm.decrypt(key, sifreli));
    }

    @Test
    void yanlisAnahtarlaCozulemez() throws Exception {
        byte[] sifreli = AesGcm.encrypt(anahtar(), "gizli".getBytes(StandardCharsets.UTF_8));
        assertThrows(GeneralSecurityException.class, () -> AesGcm.decrypt(anahtar(), sifreli));
    }

    @Test
    void bosVeriSifreleCoz() throws Exception {
        byte[] key = anahtar();
        byte[] sifreli = AesGcm.encrypt(key, new byte[0]);
        assertEquals(28, sifreli.length);
        assertEquals(0, AesGcm.decrypt(key, sifreli).length);
    }

    @Test
    void gecersizGirdilerReddedilir() {
        assertThrows(IllegalArgumentException.class, () -> AesGcm.encrypt(new byte[15], new byte[1]));
        assertThrows(IllegalArgumentException.class, () -> AesGcm.decrypt(new byte[32], new byte[28]));
        assertThrows(GeneralSecurityException.class, () -> AesGcm.decrypt(anahtar(), new byte[27]));
        assertThrows(GeneralSecurityException.class, () -> AesGcm.decrypt(anahtar(), null));
    }
}
