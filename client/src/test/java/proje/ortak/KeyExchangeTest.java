package proje.ortak;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.security.KeyPair;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class KeyExchangeTest {

    /** Bir tam değişim yapar: [0] = istemci anahtarı, [1] = sunucu anahtarı. */
    private static byte[][] degisim(KeyExchange kex, boolean uzunluklariYaz) throws Exception {
        return degisim(kex, uzunluklariYaz, "");
    }

    private static byte[][] degisim(KeyExchange kex, boolean uzunluklariYaz, String etiket) throws Exception {
        KeyPair sunucu = kex.generateKeyPair();
        byte[] kexServer = sunucu.getPublic().getEncoded();          // KEX_SERVER verisi
        KeyExchange.ClientResult istemci = kex.clientExchange(kexServer);
        byte[] kexClient = istemci.message();                         // KEX_CLIENT verisi
        byte[] sunucuAnahtari = kex.serverFinish(sunucu, kexClient);
        if (uzunluklariYaz) {
            // Yalnızca uzunluklar yazdırılır; anahtar değerleri asla yazdırılmaz
            System.out.println(etiket + "KEX_SERVER uzunluğu: " + kexServer.length + " bayt");
            System.out.println(etiket + "KEX_CLIENT uzunluğu: " + kexClient.length + " bayt");
        }
        return new byte[][] {istemci.aesKey(), sunucuAnahtari};
    }

    @Test
    void kyberIkiTarafAyniAnahtariUretir() throws Exception {
        byte[][] k = degisim(KeyExchangeMethod.KYBER.create(), true, "[KYBER] ");
        assertEquals(16, k[0].length);
        assertEquals(16, k[1].length);
        assertArrayEquals(k[0], k[1]);
    }

    @Test
    void kyberArtArdaDegisimlerFarkliAnahtarUretir() throws Exception {
        KeyExchange kex = KeyExchangeMethod.KYBER.create();
        byte[][] a = degisim(kex, false);
        byte[][] b = degisim(kex, false);
        assertFalse(Arrays.equals(a[0], b[0]));
    }

    @Test
    void rsaIkiTarafAyniAnahtariUretir() throws Exception {
        byte[][] k = degisim(KeyExchangeMethod.RSA.create(), true, "[RSA] ");
        assertEquals(16, k[0].length);
        assertEquals(16, k[1].length);
        assertArrayEquals(k[0], k[1]);
    }

    @Test
    void rsaArtArdaDegisimlerFarkliAnahtarUretir() throws Exception {
        KeyExchange kex = KeyExchangeMethod.RSA.create();
        byte[][] a = degisim(kex, false);
        byte[][] b = degisim(kex, false);
        assertFalse(Arrays.equals(a[0], b[0]));
    }

    @Test
    void dhIkiTarafAyniAnahtariUretir() throws Exception {
        byte[][] k = degisim(KeyExchangeMethod.DH.create(), true, "[DH] ");
        assertEquals(16, k[0].length);
        assertEquals(16, k[1].length);
        assertArrayEquals(k[0], k[1]);
    }

    @Test
    void dhArtArdaDegisimlerFarkliAnahtarUretir() throws Exception {
        KeyExchange kex = KeyExchangeMethod.DH.create();
        byte[][] a = degisim(kex, false);
        byte[][] b = degisim(kex, false);
        assertFalse(Arrays.equals(a[0], b[0]));
    }

    @Test
    void ecdhIkiTarafAyniAnahtariUretir() throws Exception {
        byte[][] k = degisim(KeyExchangeMethod.ECDH.create(), true, "[ECDH] ");
        assertEquals(16, k[0].length);
        assertEquals(16, k[1].length);
        assertArrayEquals(k[0], k[1]);
    }

    @Test
    void ecdhArtArdaDegisimlerFarkliAnahtarUretir() throws Exception {
        KeyExchange kex = KeyExchangeMethod.ECDH.create();
        byte[][] a = degisim(kex, false);
        byte[][] b = degisim(kex, false);
        assertFalse(Arrays.equals(a[0], b[0]));
    }
}
