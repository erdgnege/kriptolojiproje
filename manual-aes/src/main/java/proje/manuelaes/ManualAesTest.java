package proje.manuelaes;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class ManualAesTest {

    static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            sb.append(String.format("%02x", x));
        }
        return sb.toString();
    }

    @Test
    void anahtarGenisletmeSonRoundAnahtari() {
        byte[] rk = ManualAes.expandKey(hex("2b7e151628aed2a6abf7158809cf4f3c"));
        assertEquals(176, rk.length);
        byte[] last = new byte[16];
        System.arraycopy(rk, 160, last, 0, 16);
        assertEquals("d014f9a8c9ee2589e13f0cc8b6630ca6", toHex(last));
    }

    @Test
    void tekBlokFips197() {
        byte[] c = ManualAes.encryptBlock(hex("000102030405060708090a0b0c0d0e0f"),
                hex("00112233445566778899aabbccddeeff"));
        assertEquals("69c4e0d86a7b0430d8cdb78070b4c55a", toHex(c));
    }

    @Test
    void tekBlokSp80038a() {
        byte[] c = ManualAes.encryptBlock(hex("2b7e151628aed2a6abf7158809cf4f3c"),
                hex("6bc1bee22e409f96e93d7e117393172a"));
        assertEquals("3ad77bb40d7a3660a89ecaf32466ef97", toHex(c));
    }

    @Test
    void cbcTamBlokDolguluIkiBlokVerir() {
        byte[] c = ManualAes.encryptCbc(hex("2b7e151628aed2a6abf7158809cf4f3c"),
                hex("000102030405060708090a0b0c0d0e0f"), hex("6bc1bee22e409f96e93d7e117393172a"));
        assertEquals("7649abac8119b246cee98e9b12e9197d8964e0b149c10b7b682e6e39aaeb731c", toHex(c));
    }

    @Test
    void cbcMerhabaKtu() {
        byte[] c = ManualAes.encryptCbc(hex("2b7e151628aed2a6abf7158809cf4f3c"),
                hex("000102030405060708090a0b0c0d0e0f"), "Merhaba KTU".getBytes(StandardCharsets.UTF_8));
        assertEquals("83a450721d5ee76a93dbb7ab822a691e", toHex(c));
    }

    @Test
    void ecbAyniBloklarAyniSifreliMetinVerir() {
        byte[] key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        byte[] block = hex("6bc1bee22e409f96e93d7e117393172a");
        byte[] plain = new byte[32];
        System.arraycopy(block, 0, plain, 0, 16);
        System.arraycopy(block, 0, plain, 16, 16);
        byte[] c = ManualAes.encryptEcb(key, plain);
        assertEquals(48, c.length);
        byte[] b0 = new byte[16];
        byte[] b1 = new byte[16];
        System.arraycopy(c, 0, b0, 0, 16);
        System.arraycopy(c, 16, b1, 0, 16);
        assertArrayEquals(b0, b1);
        assertEquals("3ad77bb40d7a3660a89ecaf32466ef97", toHex(b0));
    }
}