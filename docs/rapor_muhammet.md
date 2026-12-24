# Rapor taslağı: Muhammet'in bölümleri

> Kapak, 1. Giriş ve 5. Manuel AES.

---

## Kapak

**Karadeniz Teknik Üniversitesi**
Of Teknoloji Fakültesi, Yazılım Mühendisliği Bölümü

**Kriptoloji** dersi, Dr. Hakan Aydın

### Güvenli Haberleşme Projesi
İstemci ile sunucu arasında AES-128 şifreli metin ve PDF aktarımı; RSA-2048, DH-2048, ECDH ve ML-KEM-768 ile anahtar paylaşımı

| Üye | Öğrenci no |
|---|---|
| Ege Erdoğan | 445867 |
| Muhammed Mert Sığırcı | 445905 |
| Muhammet Esatoğlu | 442970 |

GitHub: https://github.com/erdgnege/kriptolojiproje
Tarih: 28 Aralık 2026

---

## 1. Giriş

Bu projede iki istemcinin (A ve B) yalnızca bir sunucu üzerinden metin ve PDF dosyası gönderdiği bir haberleşme sistemi yazdık. Amacımız aynı verinin şifresiz ve şifreli gönderildiğinde ağda nasıl göründüğünü Wireshark ile göstermek, dört farklı anahtar paylaşım yöntemini karşılaştırmak ve AES-128'i kütüphane kullanmadan yazıp kütüphane sonucuyla doğrulamaktı.

Sistem iki modda çalışır. Güvensiz modda veri şifresiz gider ve Wireshark'ta okunabilir. Güvenli modda her istemci sunucuyla ayrı bir AES-128 anahtarı paylaşır. Veri AES-GCM ile şifrelenir; sunucu gelen veriyi çözer, ekrana yazar veya kaydeder, sonra diğer istemcinin anahtarıyla yeniden şifreleyip iletir. Bu nedenle şifreleme uçtan uca değil, istemci ile sunucu arasındadır.

AES anahtarı RSA-2048, DH-2048, ECDH (P-256) veya ML-KEM-768 (Kyber) ile paylaşılır. Bu yöntemler veriyi değil yalnızca 16 baytlık AES anahtarını taşır.

**Platform ve kullanılan araçlar**

| Bileşen | Sürüm / açıklama |
|---|---|
| Dil | Java 17 |
| Derleme | Maven, çok modüllü (client, server, manual-aes) |
| Sunucu | Spring Boot 3.5.16 (web katmanı yok, düz TCP soketi, port 5050) |
| Kriptografi kütüphanesi | Bouncy Castle bcprov-jdk18on 1.85.2 |
| Arayüz | Java Swing |
| Test | JUnit 5 |
| Ağ analizi | Wireshark |
| İşletim sistemi | [Windows 11 / ...] |

---

## 5. Manuel AES

### 5.1 Parametreler

| Parametre | Değer |
|---|---|
| Anahtar uzunluğu | 128 bit (16 bayt) |
| Blok uzunluğu | 128 bit (16 bayt) |
| Round sayısı | 10 |
| Round anahtarı | 11 adet, toplam 176 bayt |
| Modlar | Tek blok, ECB, CBC |
| Dolgu | PKCS#7 |
| Kod | `manual-aes/src/main/java/proje/manuelaes/ManualAes.java` |

Kodda `javax.crypto` veya başka bir kripto kütüphanesi kullanılmadı. 16 baytlık blok 4×4'lük bir durum matrisine sütun sütun yerleştirilir: `state[satır][sütun] = girdi[satır + 4·sütun]`.

### 5.2 Kodlanan adımlar

Her adım ayrı bir metottur:

- **subBytes:** Matristeki her bayt, 256 elemanlı S-box tablosundaki karşılığıyla değiştirilir. AES'in doğrusal olmayan tek adımıdır.
- **shiftRows:** r. satır r bayt sola döndürülür (0. satır yerinde kalır). Böylece bir sütunun baytları sonraki roundlarda farklı sütunlara dağılır.
- **mixColumns:** Her sütun, sabit bir matrisle GF(2⁸) içinde çarpılır. 2 ile çarpma `xtime` ile yapılır: bir bit sola kaydırılır, taşma olursa 0x1B ile XOR'lanır. 3 ile çarpma `xtime(b) ⊕ b`'dir.
- **addRoundKey:** Matris o roundun 16 baytlık anahtarıyla XOR'lanır.
- **expandKey:** 16 baytlık anahtardan 44 kelime (176 bayt) üretilir. Her dördüncü kelimede önceki kelimeye RotWord (bir bayt sola döndürme), SubWord (S-box) ve Rcon sabiti uygulanır. Diğer kelimeler önceki kelime ile dört geriki kelimenin XOR'udur.
- **encryptBlock:** Önce başlangıç addRoundKey yapılır, sonra 9 tam round (SubBytes, ShiftRows, MixColumns, AddRoundKey) gelir. Son roundda MixColumns yoktur.
- **encryptEcb / encryptCbc:** PKCS#7 dolgu eklenir. ECB'de bloklar birbirinden bağımsız şifrelenir. CBC'de her düz blok, önceki şifreli blokla (ilk blokta IV ile) XOR'landıktan sonra şifrelenir.

### 5.3 Doğrulama

Aşağıdaki testlerin hepsi `ManualAesTest` içinde geçmektedir:

| Test | Kaynak | Beklenen | Sonuç |
|---|---|---|---|
| Son round anahtarı (anahtar 2b7e…4f3c) | FIPS-197 Ek A.1 | d014f9a8c9ee2589e13f0cc8b6630ca6 | Geçti |
| Tek blok (anahtar 0001…0e0f) | FIPS-197 Ek C.1 | 69c4e0d86a7b0430d8cdb78070b4c55a | Geçti |
| Tek blok (anahtar 2b7e…4f3c) | NIST SP 800-38A F.1.1 | 3ad77bb40d7a3660a89ecaf32466ef97 | Geçti |
| CBC, dolgulu, 16 bayt girdi | NIST SP 800-38A F.2.1 + PKCS#7 | 7649abac…12e9197d 8964e0b1…aaeb731c | Geçti |
| CBC, "Merhaba KTU" | Proje belgesi | 83a450721d5ee76a93dbb7ab822a691e | Geçti |

### 5.4 Kütüphaneyle karşılaştırma

`AesComparison` aracı aynı anahtar ve metni hem manuel koda hem Java'nın kendi AES'ine (`javax.crypto`) verir. Tam çıktı: `docs/aes_karsilastirma.txt`.

| Durum | Sonuç | Neden |
|---|---|---|
| Tek blok | Aynı | İki taraf aynı AES blok fonksiyonunu çalıştırır. |
| ECB + PKCS#7 | Aynı | Java'daki `PKCS5Padding` adı, 16 baytlık blokta PKCS#7 ile aynı dolguyu yapar. |
| CBC + PKCS#7 | Aynı | Aynı IV verildi. IV değişirse şifreli metin tamamen değişir. |
| Dolgusuz ECB (32 bayt girdi) | İlk 32 bayt aynı, uzunluk farklı (48'e karşı 32) | Girdi 16'nın katı olduğunda PKCS#7 sona tam bir dolgu bloğu ekler; dolgusuz modda bu blok yoktur. |
| GCM | Farklı | GCM dolgu kullanmaz, CTR modunda çalışır ve sona 16 baytlık doğrulama etiketi ekler. Manuel AES ile sayaç bloğu (IV ‖ 00000002) şifrelenip metinle XOR'lanınca ilk blok kütüphaneyle aynı çıkar. |

### 5.5 Padding, mod ve IV farkları

- **Padding:** Blok şifreler 16 baytlık bloklarla çalışır, bu yüzden ECB ve CBC'de son blok doldurulur. PKCS#7'de n bayt eksikse sona n değerli n bayt eklenir. Girdi zaten 16'nın katıysa tam bir blok eklenir; böylece alıcı dolguyu her zaman tek anlamlı biçimde kaldırabilir.
- **ECB:** Aynı düz blok her zaman aynı şifreli bloğu verir. Karşılaştırmada iki özdeş blok iki özdeş şifreli blok üretti; bu, verideki desenleri sızdırır. Bu yüzden projede veri aktarımında ECB kullanılmadı.
- **CBC:** Her blok bir öncekine bağlandığı için desen gizlenir. Ancak IV her mesajda rastgele olmalıdır. Ayrıca CBC bütünlük sağlamaz.
- **GCM:** Projede asıl veri AES-GCM ile şifrelenir. Her pakette yeni ve rastgele 12 baytlık IV üretilir; 16 baytlık etiket sayesinde değiştirilmiş veya yanlış anahtarla şifrelenmiş paket reddedilir. GCM'de aynı anahtarla aynı IV iki kez kullanılırsa güvenlik bozulur; bu yüzden IV her pakette yeniden üretilir.