package proje.manuelaes;

/**
 * Kütüphanesiz AES-128 (Muhammet).
 *
 * Bu sınıfta javax.crypto veya başka bir kripto kütüphanesi kullanılmaz.
 * Her AES adımı ayrı bir metottur; raporun "5. Manuel AES" bölümünde
 * bu metotlar sırayla anlatılır.
 *
 * Durum matrisi (state) 4x4 bayttır ve sütun sütun dolar:
 * state[satır][sütun] = girdi[satır + 4 * sütun]
 */
public final class ManualAes {

    /** AES-128: 4 sütunluk blok, 4 kelimelik anahtar, 10 round. */
    static final int NB = 4;
    static final int NK = 4;
    static final int NR = 10;
    static final int BLOCK = 16;

    private ManualAes() {}

    /** AES S-box tablosu: her bayt için GF(2^8) tersini alıp afin dönüşüm uygular. */
    static final int[] SBOX = {
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
    };

    /** Rcon: anahtar genişletmede her 4 kelimede bir ilk bayta XOR'lanan round sabitleri. */
    static final int[] RCON = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

    // ------------------------------------------------------------------
    // Durum matrisi dönüşümleri
    // ------------------------------------------------------------------

    /** 16 baytlık girdiyi 4x4 durum matrisine sütun sütun yerleştirir. */
    static int[][] toState(byte[] in) {
        int[][] state = new int[4][NB];
        for (int c = 0; c < NB; c++) {
            for (int r = 0; r < 4; r++) {
                state[r][c] = in[r + 4 * c] & 0xff;
            }
        }
        return state;
    }

    /** Durum matrisini sütun sütun okuyarak 16 baytlık çıktıya çevirir. */
    static byte[] fromState(int[][] state) {
        byte[] out = new byte[BLOCK];
        for (int c = 0; c < NB; c++) {
            for (int r = 0; r < 4; r++) {
                out[r + 4 * c] = (byte) state[r][c];
            }
        }
        return out;
    }

    // ------------------------------------------------------------------
    // AES adımları
    // ------------------------------------------------------------------

    /** SubBytes: matristeki her baytı S-box tablosundaki karşılığıyla değiştirir (doğrusal olmayan adım). */
    static void subBytes(int[][] state) {
        for (int r = 0; r < 4; r++) {
            for (int c = 0; c < NB; c++) {
                state[r][c] = SBOX[state[r][c]];
            }
        }
    }

    /** ShiftRows: r. satırı r bayt sola döndürür; 0. satır yerinde kalır. Sütunlar arası yayılmayı sağlar. */
    static void shiftRows(int[][] state) {
        for (int r = 1; r < 4; r++) {
            int[] row = new int[NB];
            for (int c = 0; c < NB; c++) {
                row[c] = state[r][(c + r) % NB];
            }
            state[r] = row;
        }
    }

    /** xtime: GF(2^8) içinde 2 ile çarpma; taşma olursa indirgeme polinomu 0x1b ile XOR'lanır. */
    static int xtime(int b) {
        int x = b << 1;
        if ((b & 0x80) != 0) {
            x ^= 0x1b;
        }
        return x & 0xff;
    }

    /** GF(2^8) çarpımı: b'yi a'nın bitlerine göre xtime ile ikiye katlayıp XOR'layarak toplar. */
    static int gmul(int a, int b) {
        int result = 0;
        while (a != 0) {
            if ((a & 1) != 0) {
                result ^= b;
            }
            b = xtime(b);
            a >>= 1;
        }
        return result;
    }

    /**
     * MixColumns: her sütunu sabit matrisle (02 03 01 01 / 01 02 03 01 / 01 01 02 03 / 03 01 01 02)
     * GF(2^8) içinde çarpar. Bir sütundaki bir baytın değişmesi sütunun tamamını etkiler.
     */
    static void mixColumns(int[][] state) {
        for (int c = 0; c < NB; c++) {
            int a0 = state[0][c], a1 = state[1][c], a2 = state[2][c], a3 = state[3][c];
            state[0][c] = gmul(2, a0) ^ gmul(3, a1) ^ a2 ^ a3;
            state[1][c] = a0 ^ gmul(2, a1) ^ gmul(3, a2) ^ a3;
            state[2][c] = a0 ^ a1 ^ gmul(2, a2) ^ gmul(3, a3);
            state[3][c] = gmul(3, a0) ^ a1 ^ a2 ^ gmul(2, a3);
        }
    }

    /** AddRoundKey: durum matrisini o roundun 16 baytlık anahtarıyla XOR'lar. */
    static void addRoundKey(int[][] state, byte[] roundKeys, int round) {
        int offset = round * BLOCK;
        for (int c = 0; c < NB; c++) {
            for (int r = 0; r < 4; r++) {
                state[r][c] ^= roundKeys[offset + r + 4 * c] & 0xff;
            }
        }
    }

    // ------------------------------------------------------------------
    // Anahtar genişletme
    // ------------------------------------------------------------------

    /** RotWord: 4 baytlık kelimeyi bir bayt sola döndürür: [a0,a1,a2,a3] -> [a1,a2,a3,a0]. */
    static int[] rotWord(int[] w) {
        return new int[] {w[1], w[2], w[3], w[0]};
    }

    /** SubWord: kelimenin her baytına S-box uygular. */
    static int[] subWord(int[] w) {
        return new int[] {SBOX[w[0]], SBOX[w[1]], SBOX[w[2]], SBOX[w[3]]};
    }

    /**
     * expandKey: 16 baytlık anahtardan 11 round anahtarı (44 kelime = 176 bayt) üretir.
     * Her 4. kelimede önceki kelimeye RotWord, SubWord ve Rcon uygulanır;
     * diğer kelimeler önceki kelime ile 4 geriki kelimenin XOR'udur.
     */
    static byte[] expandKey(byte[] key) {
        if (key == null || key.length != BLOCK) {
            throw new IllegalArgumentException("Anahtar 16 bayt olmalı");
        }
        int totalWords = NB * (NR + 1);
        int[][] w = new int[totalWords][];
        for (int i = 0; i < NK; i++) {
            w[i] = new int[] {key[4 * i] & 0xff, key[4 * i + 1] & 0xff, key[4 * i + 2] & 0xff, key[4 * i + 3] & 0xff};
        }
        for (int i = NK; i < totalWords; i++) {
            int[] temp = w[i - 1];
            if (i % NK == 0) {
                temp = subWord(rotWord(temp));
                temp = new int[] {temp[0] ^ RCON[i / NK - 1], temp[1], temp[2], temp[3]};
            }
            int[] prev = w[i - NK];
            w[i] = new int[] {prev[0] ^ temp[0], prev[1] ^ temp[1], prev[2] ^ temp[2], prev[3] ^ temp[3]};
        }
        byte[] out = new byte[totalWords * 4];
        for (int i = 0; i < totalWords; i++) {
            for (int j = 0; j < 4; j++) {
                out[4 * i + j] = (byte) w[i][j];
            }
        }
        return out;
    }

    // ------------------------------------------------------------------
    // Şifreleme
    // ------------------------------------------------------------------

    /**
     * 16 baytlık anahtarla 16 baytlık tek bloğu şifreler.
     * Başlangıçta addRoundKey, 9 tam round (SubBytes, ShiftRows, MixColumns, AddRoundKey),
     * son roundda MixColumns yoktur.
     */
    public static byte[] encryptBlock(byte[] key, byte[] block) {
        return encryptBlockWithRoundKeys(expandKey(key), block);
    }

    /** Önceden genişletilmiş anahtarla tek blok şifreler; ECB ve CBC'de anahtar bir kez genişletilir. */
    static byte[] encryptBlockWithRoundKeys(byte[] roundKeys, byte[] block) {
        if (block == null || block.length != BLOCK) {
            throw new IllegalArgumentException("Blok 16 bayt olmalı");
        }
        int[][] state = toState(block);
        addRoundKey(state, roundKeys, 0);
        for (int round = 1; round < NR; round++) {
            subBytes(state);
            shiftRows(state);
            mixColumns(state);
            addRoundKey(state, roundKeys, round);
        }
        subBytes(state);
        shiftRows(state);
        addRoundKey(state, roundKeys, NR);
        return fromState(state);
    }

    /**
     * PKCS#7 dolgu: eksik bayt sayısı n ise sona n tane n değerli bayt eklenir.
     * Girdi 16'nın katıysa sona tam bir blok (16 tane 0x10) eklenir.
     */
    static byte[] pkcs7Pad(byte[] plain) {
        int pad = BLOCK - (plain.length % BLOCK);
        byte[] out = new byte[plain.length + pad];
        System.arraycopy(plain, 0, out, 0, plain.length);
        for (int i = plain.length; i < out.length; i++) {
            out[i] = (byte) pad;
        }
        return out;
    }

    /** PKCS#7 dolgulu ECB: her blok aynı anahtarla birbirinden bağımsız şifrelenir. */
    public static byte[] encryptEcb(byte[] key, byte[] plain) {
        byte[] roundKeys = expandKey(key);
        byte[] padded = pkcs7Pad(plain);
        byte[] out = new byte[padded.length];
        byte[] block = new byte[BLOCK];
        for (int i = 0; i < padded.length; i += BLOCK) {
            System.arraycopy(padded, i, block, 0, BLOCK);
            System.arraycopy(encryptBlockWithRoundKeys(roundKeys, block), 0, out, i, BLOCK);
        }
        return out;
    }

    /**
     * PKCS#7 dolgulu CBC: her düz blok, şifrelenmeden önce bir önceki şifreli blokla
     * (ilk blokta IV ile) XOR'lanır. Çıktıya IV eklenmez.
     */
    public static byte[] encryptCbc(byte[] key, byte[] iv, byte[] plain) {
        if (iv == null || iv.length != BLOCK) {
            throw new IllegalArgumentException("IV 16 bayt olmalı");
        }
        byte[] roundKeys = expandKey(key);
        byte[] padded = pkcs7Pad(plain);
        byte[] out = new byte[padded.length];
        byte[] prev = iv.clone();
        byte[] block = new byte[BLOCK];
        for (int i = 0; i < padded.length; i += BLOCK) {
            for (int j = 0; j < BLOCK; j++) {
                block[j] = (byte) (padded[i + j] ^ prev[j]);
            }
            prev = encryptBlockWithRoundKeys(roundKeys, block);
            System.arraycopy(prev, 0, out, i, BLOCK);
        }
        return out;
    }
}