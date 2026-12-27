# Rapor Bölümleri: Ege Erdoğan (445867)

> Bu dosya raporun 2, 3 ve 6. bölümlerini içerir. Esat birleştirirken başlık numaralarını koruyabilir.
> Ekran görüntüleri `docs/ekran/` klasöründedir; dosya adları her şeklin altında yazılıdır.

---

## 2. Sistem Mimarisi

Sistem bir sunucu ve iki istemciden oluşur. İstemciler birbirine doğrudan bağlanmaz; bütün trafik TCP üzerinden, 5050 numaralı porttan sunucuya gider ve sunucu tarafından diğer istemciye iletilir.

### 2.1 Ağ yapısı

Testler iki bilgisayarla yapıldı. İki bilgisayar da aynı iPhone'un internet paylaşımına (Wi-Fi) bağlandı. Okul ve yurt ağları cihazların birbirine bağlanmasını engelleyebildiği için bu yöntem seçildi.

```
                 iPhone internet paylaşımı (172.20.10.0/28, ağ geçidi 172.20.10.1)
                                      │
            ┌─────────────────────────┴─────────────────────────┐
            │                                                   │
 ┌──────────┴───────────┐                         ┌─────────────┴────────────┐
 │ Bilgisayar 1 (Ege)   │                         │ Bilgisayar 2 (Mert)      │
 │ 172.20.10.4          │      TCP, port 5050     │ 172.20.10.2              │
 │                      │◄───────────────────────►│                          │
 │ Sunucu (server.jar)  │                         │ İstemci A (Swing)        │
 │ Wireshark            │                         │ İstemci B (Swing)        │
 └──────────────────────┘                         │ Wireshark                │
                                                  └──────────────────────────┘
```

| Bilgisayar | IP adresi | Çalışan program | Wireshark kaydı |
|---|---|---|---|
| Ege | 172.20.10.4 | Sunucu, port 5050 | `*_sunucu.pcapng` |
| Mert | 172.20.10.2 | İstemci A ve İstemci B | `*_istemci.pcapng` |

![Ege'nin ipconfig çıktısı](<ekran/Ekran görüntüsü 2026-12-26 163923.png>)
*Şekil 2.1: Sunucu bilgisayarının IP adresi (172.20.10.4)* — `Ekran görüntüsü 2026-12-26 163923.png`

![Mert'in ipconfig çıktısı](<ekran/Ekran görüntüsü 2026-12-26 163936.png>)
*Şekil 2.2: İstemci bilgisayarının IP adresi (172.20.10.2)* — `Ekran görüntüsü 2026-12-26 163936.png`

### 2.2 Yazılım yapısı

Proje Java 17 ile yazılmış, Maven ile derlenen üç modülden oluşur:

| Modül | İçerik | Sorumlu |
|---|---|---|
| `client` | Ortak sınıflar (paket protokolü, anahtar değişimi, AES-GCM, dosya aktarımı), istemci bağlantısı ve arayüz | Mert, Esat, Ege |
| `server` | Spring Boot ile başlatılan TCP sunucu; oturum yönetimi, yönlendirme, yeniden şifreleme | Ege |
| `manual-aes` | Kütüphanesiz AES-128 ve karşılaştırma aracı | Esat |

Sunucu ve istemci paket biçimini aynı sınıftan (`PacketProtocol`) kullanır. Böylece iki tarafın veriyi farklı yorumlaması önlenmiştir.

Sunucu dört sınıftan oluşur:

| Sınıf | Görevi |
|---|---|
| `ServerApplication` | Spring Boot ile programı başlatır, port ayarını okur (varsayılan 5050). Web katmanı yoktur. |
| `SocketServer` | Portu dinler; bağlanan her istemci için ayrı bir thread açar. |
| `ClientSession` | Tek istemcinin oturumu: tanışma, anahtar değişimi, gelen paketlerin çözülmesi, yeniden şifrelenip iletilmesi. |
| `MessageRouter` | En fazla iki istemciyi tutar; birinden geleni diğerine verir. Üçüncü istemciyi ve aynı adı ikinci kez reddeder. |

Her istemciye ayrı thread açılmasının nedeni, okuma işleminin veri gelene kadar beklemesidir. Tek thread olsaydı sunucu A'dan mesaj beklerken B'den gelen mesajı okuyamazdı.

### 2.3 Paket biçimi

TCP veriyi mesaj sınırı olmadan, kesintisiz bir bayt akışı olarak taşır. Alıcının mesajların nerede bittiğini bilebilmesi için her paketin önüne 9 baytlık bir başlık konmuştur:

| Alan | Boyut | Açıklama |
|---|---|---|
| Uzunluk | 4 bayt | Yalnızca veri kısmının boyu (big-endian) |
| Tip | 1 bayt | HELLO=1, KEX_SERVER=2, KEX_CLIENT=3, READY=4, TEXT=5, FILE_START=6, FILE_CHUNK=7, FILE_END=8, ACK=9, ERROR=10 |
| Mesaj no | 4 bayt | Gönderenin verdiği numara; ACK hangi mesajın onaylandığını bununla bildirir |
| Veri | değişken | En fazla 1 MB |

Örnek: "OK" metni ağda `00 00 00 02 | 05 | 00 00 00 01 | 4F 4B` olarak gider. Alıcı önce uzunluğu okur, sonra tam o kadar bayt gelene kadar bekler (`readFully`).

---

## 3. Güvenli Mod Akışı

### 3.1 Bağlantı ve anahtar paylaşımı

```
 İstemci A                         Sunucu                          İstemci B
     │  HELLO "A|GUVENLI|RSA"         │                                 │
     │──────────────────────────────►│                                 │
     │  KEX_SERVER (açık anahtar)     │                                 │
     │◄──────────────────────────────│                                 │
     │  KEX_CLIENT (yöntemin cevabı)  │   (her iki taraf aynı 16 baytlık │
     │──────────────────────────────►│    AES anahtarına ulaşır: K_A)  │
     │  READY                         │                                 │
     │◄──────────────────────────────│                                 │
     │                                │  HELLO "B|GUVENLI|KYBER"        │
     │                                │◄────────────────────────────────│
     │                                │  KEX_SERVER / KEX_CLIENT / READY│
     │                                │◄───────────────────────────────►│  (anahtar K_B)
```

1. İstemci bağlanır ve `HELLO` paketiyle adını, modunu ve anahtar yöntemini bildirir.
2. Sunucu seçilen yöntem için bir anahtar çifti üretir, açık anahtarını `KEX_SERVER` ile gönderir.
3. İstemci yöntemin gerektirdiği cevabı `KEX_CLIENT` ile gönderir: RSA'da açık anahtarla şifrelenmiş AES anahtarı, DH ve ECDH'de kendi açık değeri, Kyber'de kapsül.
4. İki taraf aynı 16 baytlık AES-128 anahtarına ulaşır. DH ve ECDH'de ortak sırrın SHA-256 özetinin ilk 16 baytı kullanılır.
5. Sunucu `READY` gönderir. İstemci bundan önce veri göndermez.

Her istemcinin sunucuyla **ayrı** bir anahtarı vardır. A ile B farklı yöntemler seçebilir; testlerde A RSA, B Kyber ile bağlanmıştır.

![RSA ve Kyber anahtar değişimi](<ekran/Ekran görüntüsü 2026-12-26 163447.png>)
*Şekil 3.1: Sunucu ekranı. B Kyber, A RSA ile bağlanıyor; ardından A'nın şifreli mesajı çözülüyor* — `Ekran görüntüsü 2026-12-26 163447.png`

### 3.2 Mesajın yolu ve yeniden şifreleme

```
 A: düz metin ──AES-GCM(K_A)──► Sunucu: çöz(K_A) → ekrana yaz → AES-GCM(K_B) ──► B: çöz(K_B) → göster
                                                                                    │
 A: "iletildi" ◄─────────────────────────── ACK ◄─────────────────────────── ACK ──┘
```

Sunucuya gelen her metin ve dosya paketi üç adımdan geçer:

1. **Çözme:** Paket gönderenin anahtarıyla (K_A) çözülür. AES-GCM bir doğrulama etiketi taşıdığı için veri bozulmuşsa veya yanlış anahtarla şifrelenmişse çözme başarısız olur. Bu durumda paket iletilmez ve gönderene "Şifre çözülemedi" hatası gider.
2. **Gösterme veya kaydetme:** Metin sunucu ekranına yazılır. PDF parçaları birleştirilip `received_files/sunucu` klasörüne kaydedilir ve SHA-256 ile doğrulanır.
3. **Yeniden şifreleme:** Veri alıcının anahtarıyla (K_B) yeniden şifrelenir ve aynı mesaj numarasıyla iletilir. Alıcı mesajı aldıktan sonra `ACK` gönderir; sunucu bunu göndericiye ulaştırır ve gönderenin ekranında "iletildi" görünür.

Şifreli veri şu yapıdadır: **IV (12 bayt, her pakette yeni ve rastgele) + şifreli metin + GCM etiketi (16 bayt)**. Bu yüzden her şifreli paket düz halinden 28 bayt büyüktür.

Her istemci kendi moduna göre işlem görür: A güvenli, B güvensiz bağlıysa sunucu A'dan gelen veriyi çözer ve B'ye düz gönderir.

![Şifreli bayt ve çözülmüş metin](<ekran/Ekran görüntüsü 2026-12-26 163159.png>)
*Şekil 3.2: Sunucuya gelen şifreli verinin ilk 16 baytı ve sunucunun çözdüğü metin* — `Ekran görüntüsü 2026-12-26 163159.png`

![İletildi bildirimi](<ekran/Ekran görüntüsü 2026-12-26 163417.png>)
*Şekil 3.3: Gönderen istemcide ACK sonrası "iletildi" işareti* — `Ekran görüntüsü 2026-12-26 163417.png`

### 3.3 PDF aktarımı

PDF dosyası 16 KB'lık parçalar halinde gönderilir: `FILE_START` (dosya adı, boyut, SHA-256 özeti), ardından `FILE_CHUNK` paketleri, en sonda `FILE_END`. Bir dosyanın bütün paketleri aynı mesaj numarasını taşır. Testte gönderilen 262 KB'lık PDF 17 parçaya bölünmüştür.

Sunucu her parçayı çözer, kendi kopyasına ekler ve beklemeden alıcıya yeniden şifreleyerek iletir. Dosya sonunda sunucu ve alıcı, dosyanın boyutunu ve SHA-256 özetini kontrol eder. Tek bir bayt bile farklıysa dosya kaydedilmez.

![PDF sunucuda kaydedildi](<ekran/Ekran görüntüsü 2026-12-26 163517.png>)
*Şekil 3.4: Sunucu ekranı: PDF alındı ve kaydedildi* — `Ekran görüntüsü 2026-12-26 163517.png`

![Sunucudaki PDF](<ekran/Ekran görüntüsü 2026-12-26 163543.png>)
*Şekil 3.5: Sunucu bilgisayarında `received_files\sunucu`* — `Ekran görüntüsü 2026-12-26 163543.png`

![Alıcıdaki PDF](<ekran/Ekran görüntüsü 2026-12-26 163623.png>)
*Şekil 3.6: İstemci bilgisayarında `received_files\B`* — `Ekran görüntüsü 2026-12-26 163623.png`

### 3.4 Güvenliğin sınırları

- **Şifreleme uçtan uca değildir.** Sunucu mesajı çözüp okuyabildiği için şifreleme her istemci ile sunucu arasındadır. Ödevin istediği yapı (sunucunun çözüp yeniden şifrelemesi) gereği böyledir; sunucunun güvenilir olduğu varsayılır.
- **Sunucunun kimliği doğrulanmaz.** Sunucunun açık anahtarı bir sertifikayla imzalanmadığından, araya giren bir saldırgan kendi anahtarını gönderebilir (ortadaki adam saldırısı). Gerçek sistemlerde bu, TLS'teki gibi sertifikalarla çözülür.
- **Tanışma bilgisi açıktır.** `HELLO` paketindeki istemci adı, mod ve yöntem şifrelenmeden gider (bkz. 6. bölüm).

### 3.5 Hata durumları

| Durum | Sunucunun davranışı |
|---|---|
| Karşı istemci bağlı değil | Gönderene "Karşı istemci bağlı değil" hatası |
| Üçüncü istemci bağlanmak istiyor | "Sunucu dolu" hatası, bağlantı kapatılır |
| Aynı ad ikinci kez kullanılıyor | "Bu ad zaten kullanılıyor" hatası |
| Şifreli veri çözülemiyor | Paket iletilmez, gönderene hata gider |
| PDF'in boyutu veya özeti tutmuyor | Dosya kaydedilmez, gönderene hata gider |
| İstemci bağlantıyı koparıyor | Oturum silinir, sunucu çalışmaya devam eder |

![Karşı istemci bağlı değil](<ekran/Ekran görüntüsü 2026-12-26 163701.png>)
*Şekil 3.7: B bağlı değilken A'nın gördüğü hata* — `Ekran görüntüsü 2026-12-26 163701.png`

Sunucu, Mert'in gerçek istemcisini kullanan 12 otomatik testle denenmiştir: güvensiz ve güvenli metin, farklı yöntemlerle bağlı iki istemci, güvenli ile güvensiz istemcinin konuşması, bozuk şifreli paket, güvenli ve güvensiz PDF aktarımı, dolu sunucu ve aynı ad.

---

## 6. Wireshark Analizi

Kayıtlar iki bilgisayarda aynı anda alındı: sunucu tarafında Ege'nin, istemci tarafında Mert'in bilgisayarında. Beş senaryo için toplam 10 dosya `pcap_logs/` klasöründedir. Projeye ait paketleri görmek için Wireshark'ta `tcp.port == 5050` görüntüleme filtresi kullanılmalıdır.

| Senaryo | Sunucu tarafı | İstemci tarafı |
|---|---|---|
| Güvensiz | `guvensiz_sunucu.pcapng` | `guvensiz_istemci.pcapng` |
| RSA-2048 | `guvenli_rsa_sunucu.pcapng` | `guvenli_rsa_istemci.pcapng` |
| DH-2048 | `guvenli_dh_sunucu.pcapng` | `guvenli_dh_istemci.pcapng` |
| ECDH (ECC) | `guvenli_ecc_sunucu.pcapng` | `guvenli_ecc_istemci.pcapng` |
| Kyber (ML-KEM-768) | `guvenli_kyber_sunucu.pcapng` | `guvenli_kyber_istemci.pcapng` |

Her senaryoda A bir metin ve aynı 262 KB'lık PDF'i gönderdi. Her kayıtta iki TCP bağlantısı vardır: A–sunucu ve sunucu–B.

### 6.1 Güvensiz mod: içerik okunuyor

`guvensiz_sunucu.pcapng` kaydında Follow TCP Stream ile A'nın bağlantısı açıldığında şunlar düz olarak okunur:

- Tanışma: `A|GUVENSIZ|YOK`
- Mesaj: `merhaba bu bir şifresiz mesaj`
- PDF'in dosya adı (`DönemSonuProjeRaporu.pdf`) ve dosyanın başındaki `%PDF` imzası

PDF'in gövdesi Wireshark'ta anlamsız karakterler gibi görünür. Bunun nedeni şifreleme değil, PDF içeriğinin zaten sıkıştırılmış olmasıdır. Ağı dinleyen biri dosyayı paketlerden yeniden birleştirip açabilir.

### 6.2 Güvenli mod: içerik okunmuyor

Dört güvenli kayıtta da aynı arama yapıldığında mesaj metni, dosya adı ve `%PDF` imzası **bulunamaz**. `READY` paketinden sonraki bütün `TEXT` ve `FILE_*` paketlerinin verisi rastgele görünen baytlardan oluşur. Aynı metin her seferinde farklı bir rastgele IV ile şifrelendiği için A–sunucu ve sunucu–B bağlantılarındaki şifreli baytlar da birbirinden farklıdır; bu, sunucunun veriyi farklı anahtarla yeniden şifrelediğini ağ üzerinden de gösterir.

Güvenli modda şifreli metin paketlerinin boyutları 12 bayt IV ve 16 bayt etiket kadar büyüktür:

| Senaryo | TEXT veri boyutu (bayt) | Düz metin (bayt) |
|---|---|---|
| RSA | 62 | 34 |
| DH | 56 | 28 |
| ECDH | 57 | 29 |
| Kyber | 59 | 31 |

### 6.3 Güvenli modda neden bazı alanlar açık görünüyor?

Güvenli kayıtlarda da başta okunabilen kısımlar vardır:

- **`HELLO` paketi** (`A|GUVENLI|RSA`): Anahtar henüz paylaşılmadığı için şifrelenemez. İstemcinin adı ve seçtiği yöntem bu yüzden ağda görülür.
- **Açık anahtarlar** (`KEX_SERVER`, DH ve ECDH'de `KEX_CLIENT`): Açık anahtarın gizli olması gerekmez; güvenlik, karşılık gelen gizli anahtarın paylaşılmamasına dayanır. RSA'daki `KEX_CLIENT` ise açık anahtarla şifrelenmiş AES anahtarıdır, Kyber'deki de kapsüldür; ikisinden de gizli anahtar olmadan AES anahtarı elde edilemez.
- **Paket başlıkları** (uzunluk, tip, mesaj no): Şifrelenmez. Dinleyen biri mesajın içeriğini göremese de ne zaman, hangi tipte ve ne büyüklükte veri gittiğini görebilir.

### 6.4 Anahtar değişimi paketlerinin boyutu

Wireshark kayıtlarındaki anahtar değişimi paketlerinin veri boyutları, Mert'in ölçüm aracının bulduğu değerlerle aynıdır:

| Yöntem | KEX_SERVER (bayt) | KEX_CLIENT (bayt) | İki paketin toplamı, başlıklar dahil (bayt) |
|---|---|---|---|
| ECDH (P-256) | 91 | 91 | 200 |
| RSA-2048 | 294 | 256 | 568 |
| DH-2048 | 810 | 811 | 1639 |
| Kyber (ML-KEM-768) | 1206 | 1088 | 2312 |

Kyber'in paketleri en büyüktür: kuantum bilgisayarlara dayanıklılık, daha büyük anahtar ve kapsül boyutu karşılığında elde edilir. ECDH aynı işi en küçük paketlerle yapar. DH'nin paketleri, açık anahtarla birlikte grup parametrelerini de taşıdığı için büyüktür.

### 6.5 Kayıtlarla ilgili not

Kayıtlar alınırken Wireshark yakalama filtresi uygulanmadığı için dosyalarda projeyle ilgisi olmayan arka plan trafiği de (bilgisayarların başka sunuculara yaptığı TLS bağlantıları) bulunmaktadır. Bu paketler şifreli olduğundan içerikleri görülmez ve analizi etkilemez; projeye ait trafik `tcp.port == 5050` filtresiyle ayrılır.
