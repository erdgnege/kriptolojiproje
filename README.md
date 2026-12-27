# KTÜ OFTF Yazılım Mühendisliği — Güvenli Haberleşme Projesi

Bu proje, **Karadeniz Teknik Üniversitesi Of Teknoloji Fakültesi Yazılım Mühendisliği Bölümü Kriptoloji Dersi** kapsamında geliştirilmiştir.

Sistem; bir merkezi sunucu (Master) ve iki bağımsız istemci (Slave) arasında güvenli (istemci ile sunucu arasında şifreli) ve güvensiz veri (metin ve PDF dosyası) aktarımını sağlamak, farklı anahtar değişim protokollerinin performans metriklerini ölçmek ve kütüphanesiz AES-128 algoritmasını doğrulamak amacıyla tasarlanmıştır.

---

## 👥 Grup Bilgileri ve Görev Dağılımı

| Öğrenci No | Adı Soyadı | Rol | Sorumluluk Alanı / Branch |
| :--- | :--- | :--- | :--- |
| **445867** | **Ege Erdoğan** | **Master (Takım Kaptanı)** | `master-server`<br>• Çoklu istemci destekli TCP Sunucu mimarisi<br>• Mesaj ve dosya yönlendirme (Routing) köprüsü<br>• AES-128 Re-encryption (Yeniden Şifreleme) mekanizması<br>• Ağ protokolü standardı (`PacketProtocol`) ve Wireshark analizi |
| **445905** | **Muhammed Mert Sığırcı** | **Slave 1** | `slave-1-client-crypto`<br>• TCP İstemci ağ bağlantısı ve multithreading altyapısı<br>• Bouncy Castle ile hibrit anahtar değişimi (RSA-2048, DH-2048, ECC, Kyber/ML-KEM-768)<br>• Kütüphaneli AES-128 şifreleme/çözme motoru<br>• Süre (ms) ve paket boyutu benchmark modülü |
| **442970** | **Muhammet Esatoğlu** | **Slave 2** | `slave-2-manual-aes-ui`<br>• Kütüphanesiz (Sıfırdan) AES-128 implementasyonu (S-Box, ShiftRows, MixColumns, AddRoundKey)<br>• Manuel AES vs. Kütüphaneli AES doğrulama testleri<br>• PDF dosyası binary okuma/yazma ve chunk iletim yöneticisi<br>• İstemci kullanıcı arayüzü ve hata yönetimi |

---

## 🛠️ Teknoloji ve Kütüphane Tercihleri

* **Programlama Dili:** Java 17+
* **Sunucu Çatısı:** Spring Boot 3.5.16 (yalnızca başlatma; web katmanı yok) + standart Java TCP soketleri
* **Kriptografi Kütüphanesi:** Bouncy Castle 1.85.2 (`bcprov-jdk18on`)
* **Test:** JUnit 5
* **Arayüz:** Java Swing
* **Proje Yönetimi ve Derleme:** Maven (Multi-Module Architecture)
* **Paket Analizi:** Wireshark (`.pcapng`)
* **Sürüm Kontrol Sistemi:** Git & GitHub (3 Bağımsız Geliştirme Branch'i)

---

## 🏛️ Sistem Mimarisi ve Çalışma Prensipleri

İstemciler birbirine doğrudan bağlanmaz. Tüm trafik merkezi sunucu üzerinden akar:
1. **Güvensiz Mod:** Veriler (metin veya PDF) ağ üzerinde şifrelenmeden düz metin (plaintext) / ham bayt olarak iletilir. Paketler Wireshark ile açıkça izlenebilir.
2. **Güvenli Mod:** 
   * İstemciler ile Sunucu arasında seçilen anahtar dağıtım protokolü (**RSA-2048, DH-2048, ECC/ECDH veya Kyber ML-KEM-768**) üzerinden bir **AES-128** simetrik oturum anahtarı paylaşılır.
   * Gönderici istemci veriyi kendi oturum anahtarıyla şifreler.
   * Sunucu gelen şifreli veriyi çözer, doğrular ve hedef istemcinin oturum anahtarıyla **yeniden şifreleyerek (re-encrypt)** hedefe ulaştırır.
   * Sunucu veriyi çözebildiği için şifreleme **uçtan uca değil, her istemci ile sunucu arasındadır.** Veri AES-128-GCM ile şifrelenir; her pakette yeni bir IV kullanılır.
3. **Manuel AES-128:** Harici hiçbir kripto kütüphanesi kullanılmadan saf Java ile kodlanan blok şifreleme adımları, kütüphaneli sonuçla test vektörleri üzerinden karşılaştırılır.

---

## 📂 Dizin Yapısı

```text
kriptoloji-guvenli-haberlesme/
├── server/               # Master Sunucu (Spring Boot & TCP Socket Server)
├── client/               # Slave İstemci Uygulaması (Ağ, UI ve Hibrit Kripto)
├── manual-aes/           # Kütüphanesiz Sıfırdan AES-128 İmplementasyonu
├── pcap_logs/            # Wireshark trafik yakalama kayıtları (.pcapng)
├── docs/                 # Rapor bölümleri, ölçümler (olcumler.csv), AES karşılaştırması, ekran görüntüleri
└── pom.xml               # Ana Maven modül yapılandırması

---

## ⚙️ Kurulum

1. **JDK 17 veya üstü** (yalnızca JRE yetmez). Kontrol: `java -version`
2. **Maven 3.9+**. Kontrol: `mvn -version`
3. Maven'ın doğru Java'yı kullandığından emin olun: `mvn -version` çıktısındaki *Java version* 17 veya üstü olmalıdır. Değilse `JAVA_HOME` ortam değişkenini JDK klasörüne yönlendirin.

   Windows (PowerShell) örneği:
   ```powershell
   $env:JAVA_HOME = "C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot"
   ```

> **Not:** Bilgisayarda eski bir Java (ör. Java 8) da kuruluysa düz `java` komutu onu çalıştırabilir ve `UnsupportedClassVersionError` hatası alınır. Bu durumda `"%JAVA_HOME%\bin\java"` (cmd) veya `& "$env:JAVA_HOME\bin\java"` (PowerShell) kullanın.

## 🧪 Derleme ve Testler

Proje klasöründe:
```
mvn clean test
```
Üç modülün testleri çalışır (paket protokolü, dört anahtar yöntemi, AES-GCM, dosya aktarımı, istemci bağlantısı, sunucu, manuel AES). Sonunda `BUILD SUCCESS` görülmelidir.

## ▶️ Çalıştırma

### 1. Sunucu
```
mvn -q package -DskipTests
java -jar server/target/server-1.0.0.jar
```
`Sunucu 5050 portunda dinliyor` yazısı görülmelidir. Farklı port için: `--sunucu.port=6000`.
Sunucuya gelen dosyalar `received_files/sunucu/` klasörüne kaydedilir.

### 2. İstemciler (iki ayrı terminalde)
```
mvn -q -pl client compile exec:java "-Dexec.mainClass=proje.istemci.ClientApp"
```
Açılan pencerede sunucunun IP adresini, portu (5050) ve istemci adını (`A`, `B`) girin; güvensiz veya güvenli modu ve anahtar yöntemini seçip **Bağlan**'a basın. Alınan dosyalar `received_files/<istemci adı>/` klasörüne kaydedilir.

### 3. Yardımcı araçlar
```
mvn -q -pl client compile exec:java "-Dexec.mainClass=proje.istemci.Benchmark"
mvn -q -pl manual-aes compile exec:java "-Dexec.mainClass=proje.manuelaes.AesComparison"
```
`Benchmark` dört yöntemin anahtar üretme ve değişim sürelerini ile paket boyutlarını ölçer (5 ısınma + 10 ölçüm). `AesComparison` manuel AES ile kütüphaneli AES'in çıktılarını karşılaştırır.

## 🌐 İki Bilgisayarda Çalıştırma

1. İki bilgisayarı **aynı ağa** bağlayın. Okul ve yurt ağları cihazların birbirini görmesini engelleyebilir; telefonun internet paylaşımı sorunsuz çalışır.
2. Sunucu bilgisayarında `ipconfig` (Windows) ile IPv4 adresini bulun.
3. Sunucu bilgisayarında güvenlik duvarı sorduğunda Java'ya **özel ağlar** için izin verin (port 5050).
4. Sunucuyu başlatın, diğer bilgisayarda istemcileri açıp sunucunun IP adresiyle bağlanın.
5. Bağlanılamıyorsa istemci bilgisayarından `ping <sunucu-ip>` ile ağı kontrol edin.

Sunucu en fazla iki istemci kabul eder. Mod veya yöntem değiştirirken önce **Bağlantıyı Kes** düğmesine basın.

## 📡 Wireshark Kayıtları

`pcap_logs/` klasöründe beş senaryonun (güvensiz, RSA, DH, ECC, Kyber) sunucu ve istemci tarafından alınmış kayıtları bulunur. Projenin trafiğini görmek için görüntüleme filtresi:
```
tcp.port == 5050
```

