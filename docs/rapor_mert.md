## 4. Anahtar Dağıtım Yöntemleri

Projede metin ve PDF verilerinin şifrelenmesi için kullanılan 128 bitlik (16 bayt) AES oturum anahtarı, istemci ile sunucu arasında dört farklı açık anahtarlı yöntemden biriyle paylaşılmaktadır. Bu yöntemler uygulama verisini değil, yalnızca oturum boyunca kullanılacak 16 baytlık AES anahtarını güvenli biçimde karşı tarafa ulaştırmayı amaçlar. Ölçümlerin adil olabilmesi için dört yöntemin tamamı `Bouncy Castle 1.85.2` kütüphanesi üzerinden gerçeklenmiştir.

* **RSA-2048:** Sunucu 2048 bitlik bir RSA anahtar çifti üretir ve X.509 biçimindeki açık anahtarını istemciye gönderir. İstemci rastgele 16 baytlık bir AES anahtarı oluşturup sunucunun açık anahtarıyla RSA-OAEP (SHA-256) kullanarak şifreler ve geri iletir. Sunucu kendi gizli anahtarıyla bu paketi çözerek aynı 16 baytlık oturum anahtarına ulaşır.
* **DH-2048:** İki taraf da RFC 7919 standardında tanımlı sabit `ffdhe2048` grubu üzerinde kendi anahtar çiftlerini üretir ve açık değerlerini karşılıklı olarak gönderir. Taraflar kendi gizli anahtarları ile karşı tarafın açık anahtarını kullanarak aynı ortak sırrı hesaplar. Elde edilen ortak sırrın SHA-256 özetinin ilk 16 baytı AES-128 oturum anahtarı olarak kullanılır.
* **ECDH (P-256 / secp256r1):** Klasik Diffie-Hellman yönteminin eliptik eğri tabanlı karşılığıdır ve `secp256r1` (P-256) eğrisi üzerinde çalışır. İki taraf eliptik eğri açık anahtarlarını paylaştıktan sonra aynı ortak sırrı hesaplar ve bu sırrın SHA-256 özetinin ilk 16 baytını AES anahtarına dönüştürür. Benzer güvenlik düzeyini çok daha küçük anahtar boyutlarıyla sunması temel avantajıdır.
* **ML-KEM-768 (Kyber):** Kuantum sonrası kriptografi kapsamında geliştirilen bir anahtar kapsülleme mekanizmasıdır (KEM). İstemci, sunucudan aldığı açık anahtar yardımıyla rastgele bir oturum anahtarı ve bunu taşıyan bir kapsül üretir (*encapsulation*). Sunucu gönderilen kapsülü kendi gizli anahtarıyla açtığında (*decapsulation*) iki taraf da aynı 16 baytlık AES anahtarına sahip olur.

### Performans ve Paket Boyutu Ölçümleri

Karşılaştırma amacıyla geliştirilen ölçüm aracında (`Benchmark`) her yöntem için önce sonuca dahil edilmeyen **5 ısınma turu**, ardından **10 ölçüm turu** çalıştırılmış ve bu 10 turun ortalaması alınmıştır. **Anahtar üretme süresi**, yalnızca sunucunun anahtar çiftini üretmesi için geçen süreyi; **anahtar değişimi süresi** ise ağ gecikmesi hariç olmak üzere istemci ve sunucu tarafındaki toplam hesaplama süresini ifade eder. **Toplam paket boyutu**, `KEX_SERVER` ve `KEX_CLIENT` veri boyutları ile bu iki paketin 9'ar baytlık (+18 bayt) protokol başlıklarının toplamıdır. Tüm ham ölçüm verileri `docs/olcumler.csv` dosyasında yer almaktadır.

| Yöntem | Anahtar üretme (ms) | Anahtar değişimi (ms) | KEX_SERVER (bayt) | KEX_CLIENT (bayt) | Toplam paket (bayt) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| RSA-2048 | 122,245 | 1,483 | 294 | 256 | 568 |
| DH-2048 | 0,577 | 1,788 | 810,6 | 810,3 | 1638,9 |
| ECDH P-256 | 0,468 | 1,301 | 91 | 91 | 200 |
| ML-KEM-768 | 0,732 | 1,053 | 1206 | 1088 | 2312 |

Tablodaki paket boyutları, iki bilgisayar arasında gerçekleştirilen canlı denemelerin Wireshark kayıtlarındaki paketlerle de birebir aynı çıkmıştır.

Ölçüm sonuçları incelendiğinde, **RSA-2048**'in anahtar üretme süresinin ortalama 122,245 ms ile açık ara en yavaş yöntem olduğu ve turlar arasında yüksek değişkenlik gösterdiği (52–208 ms arası) görülmektedir; bunun temel nedeni 2048 bitlik modül için iki büyük asal sayının rastgele aranmasıdır. **DH-2048**'de grup parametreleri (`ffdhe2048`) sabit olduğundan anahtar üretimi oldukça hızlıdır (0,577 ms), ancak X.509 kodlu açık anahtarla birlikte grup parametreleri de ağdan iletildiği için toplam paket boyutu 1638,9 bayta çıkmaktadır. **ECDH P-256**, yalnızca 200 baytlık toplam paket boyutu ve 0,468 ms'lik anahtar üretimiyle klasik yöntemler arasında en verimli sonucu vermiştir. **ML-KEM-768 (Kyber)** ise 1,053 ms ile en hızlı anahtar değişimini gerçekleştirmiş, ancak 2312 bayt ile en büyük paket boyutuna sahip olmuştur. *Not: Ölçümler tek bilgisayarda milisaniye düzeyinde alınmıştır; işletim sistemi zamanlaması ve JVM JIT derlemesi nedeniyle farklı çalıştırmalarda küçük sapmalar oluşabilir.*

### Kuantum Dayanıklılığı

RSA-2048'in güvenliği büyük tam sayıların çarpanlarına ayrılmasına, DH-2048 ve ECDH'nin güvenliği ise ayrık logaritma problemlerine dayanmaktadır. Yeterli ölçekte ve hata düzeltmeli bir kuantum bilgisayar, Shor algoritması aracılığıyla bu üç yöntemin temelindeki problemleri pratik sürede çözebilir. Buna karşılık ML-KEM (Kyber), kafes tabanlı *Module-LWE* problemine dayanır ve NIST tarafından **FIPS 203** standardı olarak yayımlanmıştır; bilinen kuantum saldırılarına karşı dayanıklı kabul edilmektedir. Özellikle uzun süre gizli kalması gereken veriler için *"şimdi topla, sonra çöz"* (*harvest now, decrypt later*) saldırı modeli ciddi bir risk oluşturmaktadır: bugün ağdan kaydedilen şifreli trafik, gelecekte kuantum bilgisayarlar kullanılabilir hâle geldiğinde çözülebilir. Bu nedenle kritik sistemlerde kuantum sonrası yöntemlere geçiş önem taşımaktadır.

---

## 8. Sonuç

Bu projede istemci–sunucu mimarisi üzerinde hem güvensiz hem de AES-128-GCM ile şifrelenmiş güvenli modda metin ve PDF aktarımı iki farklı bilgisayar arasında başarıyla çalıştırılmıştır. Alınan Wireshark kayıtlarında güvensiz modda gönderilen içeriklerin ağ üzerinden açıkça okunabildiği, güvenli modda ise verinin şifreli aktığı ve okunamadığı doğrulanmıştır.

Dört anahtar dağıtım yönteminin karşılaştırılması, güvenlik, hız ve bant genişliği arasındaki dengeyi net biçimde ortaya koymuştur. İşlem hızı açısından **ECDH** ve **ML-KEM-768 (Kyber)**, paket boyutu açısından ise **ECDH** (200 bayt) belirgin biçimde öne çıkmaktadır. **RSA-2048**, yüksek ve değişken anahtar üretme maliyeti nedeniyle yeni sistemlerde dezavantajlı kalırken; **ML-KEM-768**, daha büyük paket boyutuna rağmen geleceğe dönük kuantum güvenliği için tercih edilmelidir. Günümüzde gerçek dünya protokollerinde (örneğin TLS 1.3) hem klasik hem kuantum sonrası güvenceyi bir arada sağlamak amacıyla ECDH ile Kyber'in birlikte kullanıldığı hibrit yöntemler yaygınlaşmaktadır.

Proje sürecinde teorik kriptografi kavramlarının gerçek ağ koduna döküldüğünde hangi pratik ayrıntıları gerektirdiğini yakından deneyimledik. Sağlayıcı (provider) farklarının ve OAEP parametrelerinin uyumluluğu nasıl etkilediğini, AES-GCM'de her paket için benzersiz IV üretmenin ve doğrulama etiketi kontrolünün bütünlük açısından önemini, ayrıca paket boyutları ile işlem sürelerinin ağ trafiğine yansımasını hem birim testlerle hem Wireshark üzerinden somut olarak gözlemlemiş olduk.