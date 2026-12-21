# BMT317 – Algoritmalar Dönem Projesi Raporu

**Üniversite:** Gazi Üniversitesi – Teknoloji Fakültesi  
**Bölüm:** Bilgisayar Mühendisliği  
**Ders:** 2026–2027 BMT317 – Algoritmalar  
**Öğretim Üyesi:** Doç. Dr. Adem Tekerek  
**Proje Konusu:** Siber Güvenlik Log Analizi ve Kısa Süreli Yoğun İstek (Burst/Flood) Takibi  
**Programlama Dili:** C (ISO C11)  

---

## 1. Problem Tanımı, Amaç ve Özgünlük

### 1.1. Problem Tanımı
Modern web sunucuları, ters vekil (reverse proxy) katmanları ve güvenlik duvarları saniyede binlerce erişim kaydı (access log) üretmektedir. Siber güvenlik açısından en kritik tehdit sınıflarından biri, belirli bir IP adresinden **kısa bir zaman penceresi içinde anormal yoğunlukta istek gönderilmesi** ile karakterize edilen saldırılardır:
- **HTTP Flood / DoS Saldırıları:** Kısa sürede aşırı sayıda istek göndererek servis kapasitesini tüketme.
- **Kaba Kuvvet (Brute-Force) Parola Denemeleri:** `/login` gibi kimlik doğrulama uç noktalarına saniyeler içinde onlarca `POST` isteği gönderme.
- **Dizin Tarama ve API Kazıma (Scraping):** `/admin`, `/api/v1/export` gibi kaynakları yüksek hızda tarama.

Gerçek üretim ortamlarında farklı sunucu düğümlerinden veya yük dengeleyicilerden toplanan erişim kayıtları her zaman kronolojik sırada gelmeyebilir. Ayrıca bir güvenlik analistinin belirli bir zaman aralığındaki kayıtları hızlıca sorgulaması ve belirli bir IP (veya tüm IP'ler) için $W$ saniyelik kayan pencere içinde $T$ yoğunluk eşiğini aşan dönemleri düşük gecikme ve düşük bellek maliyetiyle tespit etmesi gerekir.

### 1.2. Projenin Amacı
Bu projede, C programlama dili kullanılarak dış kütüphane bağımlılığı olmadan çalışan, modüler bir **Siber Güvenlik Log Analiz Uygulaması** geliştirilmiştir. Uygulama:
1. Zaman damgası, IPv4 adresi, HTTP metodu, uç nokta ve durum kodu içeren log kayıtlarını CSV formatında okuyabilir veya gerçekçi saldırı senaryoları içeren sentetik log verileri üretebilir.
2. Sırasız log kayıtlarını sıfırdan kodlanmış **Merge Sort** ile zaman sırasına dizer.
3. Kullanıcının seçtiği `[başlangıç, bitiş]` zaman aralığı (ve isteğe bağlı IP filtresi) için **Linear Search** ve **Binary Search** algoritmalarını ayrı ayrı çalıştırarak **sonuç doğruluğunu birebir doğrular** ve çalışma sürelerini karşılaştırır.
4. **Sliding Window (Kayan Pencere)** algoritmasıyla $W$ saniyelik pencerede istek sayısı eşik değeri $T$'ye ulaşan veya aşan şüpheli dönemleri tespit eder, çakışan pencereleri anlamlı saldırı dönemleri halinde birleştirerek zirve ve toplam istek sayılarını raporlar.
5. `100`, `1.000`, `5.000`, `10.000`, `50.000` ve ölçeklenebilirlik testi için `100.000` kayıt boyutlarında sıralama süresi, bellek kullanımı, tek sorgu ve çoklu sorgu ($Q=100, Q=1000$) senaryolarını deneysel olarak ölçer.

### 1.3. Özgün Tasarım Özellikleri
- **Kompakt Bellek Temsili:** IPv4 adresleri metin yerine 32-bit işaretsiz tam sayı (`uint32_t`) ve zaman damgaları 64-bit Unix epoch (`int64_t`) olarak tutulur; tek bir `LogRecord` yapısı tam olarak **80 byte** kaplar.
- **Çakışan Şüpheli Pencerelerin Birleştirilmesi:** Sliding Window yalnızca ham tetikleme noktalarını dökmek yerine, ortak istek paylaşan ardışık şüpheli pencereleri tek bir `SuspiciousPeriod` olayı olarak gruplar; dönem başlangıç/bitişi, en yoğun pencere (peak) istek sayısı ve toplam istek sayısını birlikte sunar.
- **Tek IP ve Tüm IP Tarama Modu:** Kullanıcı belirli bir IP adresini sorgulayabileceği gibi, `ALL` seçeneği ile zaman dilimindeki tüm IP adreslerini özel `(ip, timestamp)` Merge Sort + Sliding Window hattıyla otomatik tarayabilir.
- **Deterministik Saldırı Enjeksiyonu (Ground Truth):** Sentetik log üreteci deterministik xorshift32 PRNG kullanır ve bilinen saldırı dönemlerini enjekte ederek hem tekrarlanabilir benchmark hem de sıfır yanlış pozitif (0 FP) / sıfır kaçırma (0 FN) doğrulaması sağlar.

---

## 2. Algoritma Seçimi, Tasarımı ve Farklı Yaklaşımlar

Yönergenin 5. bölümü uyarınca **en az üç farklı algoritma**, **en az iki algoritma tasarım yaklaşımı** kullanılmış ve **aynı alt problem (zaman aralığı sorgusu) en az iki farklı yöntemle** çözülmüştür:

| Algoritma | Tasarım Yaklaşımı | Görevi | Kod Konumu |
|---|---|---|---|
| **Merge Sort** | Böl ve Yönet (Divide & Conquer) + Sıralama | Log kayıtlarını zaman damgasına (ve çoklu IP taramada `(ip, timestamp)` ikilisine) göre kararlı (stable) sıralama | `src/algorithms.c` |
| **Linear Search** | Arama / Doğrusal Tarama (Brute-Force) | Sırasız veya sıralı dizide `[t_start, t_end]` aralığındaki kayıtları tek geçişte bulma | `src/algorithms.c` |
| **Binary Search** (`lower_bound`, `upper_bound`) | Böl ve Yönet (Divide & Conquer) + Arama | Sıralı dizide `[t_start, t_end]` alt ve üst sınır indekslerini logaritmik zamanda bulma | `src/algorithms.c` |
| **Sliding Window** (Two Pointers) | Kayan Pencere / İki İşaretçi | Zaman sıralı isteklerde $W$ saniyelik aralıkta $\ge T$ istek içeren şüpheli dönemleri doğrusal zamanda tespit etme | `src/algorithms.c` |
| **Brute-Force Window Oracle** | Kaba Kuvvet (Doğrulama Amaçlı) | $O(m^2)$ referans hesaplama ile Sliding Window çıktılarının matematiksel doğruluğunu test etme | `src/algorithms.c` |

### 2.1. Merge Sort Tasarımı
- **Yöntem:** Üstten aşağı (top-down) özyinelemeli böl ve yönet yaklaşımı kullanılır. Dizi `mid = left + (right - left) / 2` ile iki yarıya ayrılır, alt diziler sıralanır ve birleştirilir.
- **Kararlılık (Stability):** Birleştirme koşulu `arr[i].timestamp <= arr[j].timestamp` seçildiğinden aynı saniyedeki kayıtların orijinal geliş sırası (`orig_index`) bozulmaz.
- **Bellek Optimizasyonu:** Her özyineleme adımında tekrar `malloc`/`free` çağırmak yerine, sıralama başında yalnızca **bir kez** `n * sizeof(LogRecord)` boyutunda tek bir yardımcı tampon (`tmp`) tahsis edilir ve sıralama sonunda serbest bırakılır.

### 2.2. Linear Search vs Binary Search Karşılaştırmalı Tasarımı
Aynı zaman aralığı sorgu problemi (`[start_time, end_time]` ve isteğe bağlı `target_ip`) iki farklı yaklaşımla çözülmüştür:
- **Linear Search:** Dizinin sıralı olmasını gerektirmez. `0`'dan `n-1`'e tüm kayıtları tarar; zaman damgası aralık içindeyse (ve IP filtresi uyuyorsa) sonucu ekler/sayar.
- **Binary Search:** Merge Sort ile sıralanmış dizi üzerinde iki ayrı yinelemeli ikili arama yapar:
  - `lower_bound(start_time)`: `timestamp >= start_time` koşulunu sağlayan ilk indeks (`lb`).
  - `upper_bound(end_time)`: `timestamp > end_time` koşulunu sağlayan ilk indeks (`ub`).
  - Tekrarlı zaman damgaları eksiksiz kapsanır; aralıktaki kayıtlar tam olarak `[lb, ub)` dilimindedir. Saf aralık sayımı $O(\log n)$ zamanda `ub - lb` ile doğrudan döner; kayıt toplama veya IP filtreleme gerektiğinde yalnızca bu $k = ub - lb$ kayıt taranır ($O(\log n + k)$).

### 2.3. Sliding Window (Kayan Pencere) Tasarımı
Seçilen IP adresine ait zaman sıralı $m$ adet kayıt üzerinde `left` ve `right` olmak üzere iki işaretçi yürütülür:
1. `right` işaretçisi `0`'dan `m-1`'e ilerler.
2. Pencere süresi sınırı aşıldığı sürece (`ts[right] - ts[left] > W`), `left` işaretçisi sağa kaydırılır.
3. Penceredeki güncel istek sayısı `win_count = right - left + 1` olarak hesaplanır.
4. `win_count >= threshold` ise pencere şüpheli kabul edilir. Eğer yeni pencerenin sol ucu `left`, aktif şüpheli dönemin son indeksiyle çakışıyorsa (`left <= period_last_idx`) mevcut dönem genişletilir ve zirve (`peak_window_requests`) güncellenir; çakışmıyorsa yeni bir ayrık şüpheli dönem başlatılır.

### 2.4. Hazır Fonksiyonların Gerekçelendirilmesi
Algoritmaların temel mantığının tamamı (sıralama, ikili arama, doğrusal arama, kayan pencere, tarih/IP ayrıştırma ve deterministik PRNG) sıfırdan C dilinde kodlanmıştır. Standart C kütüphanesindeki `qsort` ve `bsearch` fonksiyonları **kesinlikle kullanılmamıştır**. Yalnızca işletim sistemi ve dil temel hizmetleri için gereken aşağıdaki standart işlevler kullanılmıştır:
- Bellek yönetimi ve blok kopyalama: `malloc`, `calloc`, `realloc`, `free` (özel `tracked_*` bellek izleyici sarmalayıcısı içinde), `memcpy`, `memset`.
- Dosya ve konsol G/Ç: `fopen`, `fgets`, `fprintf`, `printf`, `sscanf`, `snprintf`.
- Yüksek çözünürlüklü zaman ölçümü: Windows `QueryPerformanceCounter` / POSIX `clock_gettime`.

---

## 3. Karmaşıklık Analizi (Big-O Zaman ve Bellek)

| Algoritma | En İyi Zaman | Ortalama Zaman | En Kötü Zaman | Ek Bellek | Önkoşul / Not |
|---|---|---|---|---|---|
| **Merge Sort** | $\Theta(n \log n)$ | $\Theta(n \log n)$ | $\Theta(n \log n)$ | $O(n)$ | Kararlı (stable), ek $O(\log n)$ yığın |
| **Linear Search (Aralık)** | $\Theta(n)$ | $\Theta(n)$ | $\Theta(n)$ | $O(1)^*$ | Sırasız dizide çalışabilir |
| **Binary Search (Sınır/Sayım)** | $O(\log n)$ | $O(\log n)$ | $O(\log n)$ | $O(1)$ | Sıralı dizi gerektirir |
| **Binary Search (Kayıt/IP Filtre)** | $O(\log n)$ | $O(\log n + k)$ | $O(\log n + k)$ | $O(1)^*$ | $k$: zaman aralığındaki kayıt sayısı |
| **Sliding Window (Tek IP)** | $\Theta(m)$ | $\Theta(m)$ | $\Theta(m)$ | $O(1)^*$ | $m$: IP'nin aralıktaki kayıt sayısı |
| **Sliding Window (Tüm IP'ler)** | $\Theta(k \log k)$ | $\Theta(k \log k)$ | $\Theta(k \log k)$ | $O(k)$ | Merge Sort `(ip, ts)` + $O(k)$ pencere |

*\* Çıktı olarak döndürülen eşleşen kayıt veya şüpheli dönem dizileri hariç ek çalışma belleğidir.*

### Matematiksel Türetmeler
1. **Merge Sort:** Her seviyede problem iki eşit alt probleme bölünür ve birleştirme doğrusal zaman alır:
   $$T(n) = 2T(n/2) + \Theta(n)$$
   Master Teoremi (Durum 2: $a=2, b=2, f(n)=\Theta(n^{\log_2 2})$) gereği $T(n) = \Theta(n \log n)$ olur. En kötü durumda dahi performansı bozulmaz (Quick Sort'un $O(n^2)$ riskini taşımaz).
2. **Binary Search:** Her karşılaştırmada arama uzayı yarıya iner:
   $$T(n) = T(n/2) + O(1) \implies O(\log_2 n)$$
   `lower_bound` ve `upper_bound` birlikte en fazla $2\lceil \log_2(n+1) \rceil$ karşılaştırma yapar (örneğin $n = 100.000$ için deneysel ölçülen karşılaştırma sayısı yalnızca **33**'tür).
3. **Sliding Window:** `right` işaretçisi $0$'dan $m-1$'e tam $m$ adım ilerler; `left` işaretçisi asla geri gitmediği için toplamda en fazla $m$ kez artar. İç `while` döngüsü tüm çalıştırma boyunca toplam $O(m)$ kez döner; dolayısıyla amortize ve en kötü durum zaman karmaşıklığı kesin olarak $O(m)$'dir.
4. **Bellek Karmaşıklığı:** `sizeof(LogRecord) = 80` byte olduğu için $n$ kayıtlık ana veri seti $80n$ byte, Merge Sort yardımcı dizisi ise ek $80n$ byte kullanır. Örneğin $n = 50.000$ için ana veri seti `3.906,25 KB` (~3,81 MB), Merge Sort sırasında tepe bellek `7.812,50 KB` (~7,63 MB) olur.

---

## 4. Doğruluk Analizi ve Test Sonuçları

Uygulama içindeki otomatik test paketi (`log_analyzer.exe --test`) 5 kapsamlı test grubunu **%100 başarı (5/5 geçti, 0 başarısız)** ile geçmektedir:

1. **Merge Sort Sınır Durumları ve Kararlılık Testi:** Boş dizi, tek eleman, ters sıralı dizi ve tekrarlı zaman damgalarına sahip dizide `orig_index` sırasının korunduğu doğrulanmıştır.
2. **Linear Search vs Binary Search Eşdeğerlik Testi:** Sol/sağ dış sınırlar, ters aralık (`start > end`), tekrarlı tek zaman damgası, IP filtreli ve tüm dizi sorgularında her iki algoritmanın **birebir aynı kayıtları** döndürdüğü kanıtlanmıştır. Ayrıca benchmark boyunca toplam **6.000 farklı sorgunun tamamında** %100 eşleşme doğrulanmıştır.
3. **Sliding Window Sınır ve $O(m^2)$ Brute-Force Doğrulaması:** Tam pencere sınırı (`dt == W` dahil, `dt == W + 1` hariç), ayrık dönemlerin ayrı raporlanması, çakışan pencerelerin birleştirilmesi ve zirve/tetikleme sayılarının $O(m^2)$ referans kaba kuvvet çözümüyle birebir örtüştüğü doğrulanmıştır.
4. **Sentetik Gerçek-Zemin (Ground Truth) Saldırı Tespiti:** 10.000 kayıttan oluşan sentetik veri setine enjekte edilen 4 saldırı döneminin tamamı (4/4) doğru IP ve zaman aralıklarıyla tespit edilmiş, normal kullanıcı trafiğinde **0 yanlış pozitif (false positive)** üretilmiştir.
5. **CSV Bütünlüğü ve Bellek Sızıntısı Kontrolü:** 250 kaydın CSV'ye yazılıp geri okunmasında sıfır veri kaybı ve özel `MemoryTracker` ile tüm test sonunda **0 byte bellek sızıntısı** doğrulanmıştır.

### Örnek Uygulama Çıktısı (`data/sample_access.csv`, 10.000 Kayıt)

**Senaryo A — Dar Zaman Aralığında Tek IP Analizi (`192.168.1.45`, `08:14:00 .. 08:16:00`, $W=10\text{ sn}$, Eşik $\ge 15$):**
- **Merge Sort:** `0,8444 ms` | `120.410` karşılaştırma | `781,25 KB` ek bellek
- **Linear Search:** `45` kayıt | `0,026100 ms` | `10.000` karşılaştırma
- **Binary Search:** `45` kayıt | `0,001200 ms` | `218` karşılaştırma (**21,75x hızlanma**, birebir eşit)
- **Sliding Window (`0,0005 ms`):** `192.168.1.45` için `2026-12-21 08:15:00 .. 08:15:08` döneminde zirve **45 istek** (Brute-Force Login saldırısı) tespit edildi.

**Senaryo B — Tüm 2 Saatlik Pencerede Tüm IP Taraması (`ALL`, `08:00:00 .. 10:00:00`, $W=10\text{ sn}$, Eşik $\ge 15$):**

| # | Şüpheli IP | Dönem Başlangıç | Dönem Bitiş | Zirve ($W=10$ sn) | Toplam İstek | Tetikleme |
|---|---|---|---|---:|---:|---:|
| 1 | `10.0.5.99` | 2026-12-21 08:45:00 | 2026-12-21 08:45:10 | 60 | 60 | 46 |
| 2 | `172.16.42.77` | 2026-12-21 09:20:00 | 2026-12-21 09:20:09 | 85 | 85 | 71 |
| 3 | `192.168.1.45` | 2026-12-21 08:15:00 | 2026-12-21 08:15:08 | 45 | 45 | 31 |
| 4 | `192.168.1.45` | 2026-12-21 09:30:00 | 2026-12-21 09:30:07 | 40 | 40 | 26 |

---

## 5. Deney Koşulları ve Performans Karşılaştırmaları

### 5.1. Deney Ortamı ve Metodoloji
- **Derleyici ve Bayraklar:** MinGW-w64 GCC 13.1.0, `-std=c11 -O2 -Wall -Wextra -Wpedantic` (0 uyarı, 0 hata)
- **İşletim Sistemi:** Windows x64
- **Zaman Ölçümü:** Windows `QueryPerformanceCounter` (mikrosaniye altı çözünürlük). Küçük veri boyutlarında ölçüm gürültüsünü engellemek için Merge Sort 5–30 kez, Binary Search 50.000 sorgu tekrarıyla ölçülüp ortalaması alınmıştır.
- **Veri Büyüklükleri:** Yönergede önerilen `100`, `1.000`, `5.000`, `10.000`, `50.000` ve ölçeklenebilirlik doğrulaması için `100.000` sırasız web erişim kaydı.
- **Sorgu Parametreleri:** 2 saatlik log aralığı içinde 60 saniyelik 1.000 rastgele (deterministik tohumlu) zaman aralığı sorgusu; Sliding Window için $W = 10\text{ sn}$ ve eşik $T = 10$ istek.
- **Ham Veri Dosyaları:** `results/benchmark_results.csv` ve `results/query_scaling.csv`.

### 5.2. Tablo 1 — Veri Boyutuna Göre Sıralama, Bellek ve Tek Sorgu ($Q = 1$) Performansı

| $N$ (Kayıt) | Veri Belleği (KB) | Merge Ek Bellek (KB) | Merge Sort (ms) | Linear $Q=1$ (ms) | Binary $Q=1$ (ms) | Sort + Binary $Q=1$ (ms) | Hızlanma (Lin/Bin) | Doğruluk |
|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| 100 | 7,81 | 7,81 | 0,0026 | 0,000095 | 0,000046 | 0,0027 | 2,1x | EVET |
| 1.000 | 78,12 | 78,12 | 0,0268 | 0,000714 | 0,000050 | 0,0268 | 14,3x | EVET |
| 5.000 | 390,62 | 390,62 | 0,2817 | 0,006203 | 0,000058 | 0,2818 | 106,9x | EVET |
| 10.000 | 781,25 | 781,25 | 0,7071 | 0,016196 | 0,000061 | 0,7071 | 264,1x | EVET |
| 50.000 | 3.906,25 | 3.906,25 | 5,0878 | 0,090393 | 0,000077 | 5,0879 | **1.171,8x** | EVET |
| 100.000 | 7.812,50 | 7.812,50 | 10,5662 | 0,180615 | 0,000078 | 10,5663 | **2.315,2x** | EVET |

### 5.3. Tablo 2 — Çoklu Sorgu ($Q = 100$ ve $Q = 1000$) & Başabaş Noktası ($Q^*$)

| $N$ (Kayıt) | Linear $Q=100$ (ms) | Sort + Binary $Q=100$ (ms) | Linear $Q=1000$ (ms) | Yalnız Binary $Q=1000$ (ms) | Sort + Binary $Q=1000$ (ms) | $Q=1000$ Toplam Hızlanma | Başabaş $Q^*$ |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 0,0095 | 0,0072 | 0,0954 | 0,0457 | 0,0483 | 1,97x | 53 |
| 1.000 | 0,0714 | 0,0318 | 0,7140 | 0,0499 | 0,0767 | 9,31x | 41 |
| 5.000 | 0,6203 | 0,2875 | 6,2033 | 0,0580 | 0,3397 | 18,26x | 46 |
| 10.000 | 1,6196 | 0,7132 | 16,1957 | 0,0613 | 0,7684 | **21,08x** | 44 |
| 50.000 | 9,0393 | 5,0955 | 90,3927 | 0,0771 | 5,1649 | **17,50x** | 57 |
| 100.000 | 18,0615 | 10,5740 | 180,6151 | 0,0780 | 10,6442 | **16,97x** | 59 |

### 5.4. Tablo 3 — Karşılaştırma Sayıları ve Sliding Window Performansı

| $N$ (Kayıt) | Merge Sort Karşılaştırma | Linear Karşılaştırma | Binary Karşılaştırma | Sliding Window Tek IP (ms) | Sliding Window Tüm IP (ms) | Tespit Edilen Dönem |
|---:|---:|---:|---:|---:|---:|---:|
| 100 | 543 | 100 | 13 | 0,000134 | 0,0035 | 2 |
| 1.000 | 8.725 | 1.000 | 19 | 0,000233 | 0,0654 | 3 |
| 5.000 | 55.220 | 5.000 | 24 | 0,000229 | 0,4091 | 4 |
| 10.000 | 120.390 | 10.000 | 26 | 0,000240 | 0,9183 | 4 |
| 50.000 | 718.285 | 50.000 | 31 | 0,000244 | 6,2501 | 4 |
| 100.000 | 1.536.463 | 100.000 | 33 | 0,000263 | 13,3127 | 4 |

### 5.5. Tablo 4 — $N = 50.000$ İçin Sorgu Sayısına ($Q$) Göre Toplam Maliyet Analizi

| Sorgu Sayısı ($Q$) | Linear Search Toplam (ms) | Merge Sort + Binary Search Toplam (ms) | Yalnız Binary Search (ms) | Daha Hızlı Yaklaşım |
|---:|---:|---:|---:|---|
| 1 | **0,0904** | 5,0879 | 0,0001 | Linear Search |
| 5 | **0,4520** | 5,0882 | 0,0004 | Linear Search |
| 10 | **0,9039** | 5,0886 | 0,0008 | Linear Search |
| 25 | **2,2598** | 5,0897 | 0,0019 | Linear Search |
| 50 | **4,5196** | 5,0916 | 0,0039 | Linear Search |
| 100 | 9,0393 | **5,0955** | 0,0077 | Merge Sort + Binary Search |
| 250 | 22,5982 | **5,1071** | 0,0193 | Merge Sort + Binary Search |
| 500 | 45,1964 | **5,1264** | 0,0386 | Merge Sort + Binary Search |
| 1.000 | 90,3927 | **5,1649** | 0,0771 | Merge Sort + Binary Search |
| 2.000 | 180,7854 | **5,2421** | 0,1543 | Merge Sort + Binary Search |

---

## 6. Sonuçların Değerlendirilmesi ve Ölçeklenebilirlik

1. **Tek Sorgu vs Çoklu Sorgu Ödünleşimi (Trade-Off):**
   - Veri seti sırasızsa ve yalnızca **tek bir sorgu ($Q=1$)** yapılacaksa Linear Search belirgin biçimde avantajlıdır ($N=50.000$'de `0,090 ms` vs `5,088 ms`). Bunun nedeni, Merge Sort'un $O(n \log n)$ ön sıralama maliyetinin tek sorguda amorti edilememesidir.
   - Ancak siber güvenlik log analizi (SIEM / olay müdahale panelleri) doğası gereği **çok sayıda ardışık sorgu** içerir. Başabaş noktası şu formülle hesaplanır:
     $$Q^* = \left\lceil \frac{T_{\text{sort}}}{T_{\text{linear}} - T_{\text{binary}}} \right\rceil$$
   - Deneysel olarak $Q^*$ yalnızca **41–59 sorgu** civarındadır. $Q = 1000$ sorguda `Merge Sort + Binary Search`, sıralama maliyeti dahil edilse dahi Linear Search'ten **17x–21x daha hızlıdır**; sıralama bir kez yapılıp saklandığında ise Binary Search tek başına **2.315x'e kadar hızlanma** sağlar.
2. **Teori ve Deney Uyumu:**
   - Binary Search karşılaştırma sayısı $N = 100$'den $N = 100.000$'e (1.000 kat artış) çıkarken yalnızca `13`'ten `33`'e yükselmiş ve teorik $2\lceil\log_2 n\rceil$ eğrisiyle tam örtüşmüştür.
   - Merge Sort süresi $N = 50.000 \to 100.000$ (2 kat artış) geçişinde `5,09 ms` $\to$ `10,57 ms` (~2,08x) artarak teorik $\Theta(n \log n)$ ölçeklenmesini doğrulamıştır.
   - Sliding Window (tek IP) süresi $m$ kayıt sayısıyla doğrusal kaldığı için mikrosaniye altında (`~0,00024 ms`) sabit kalmıştır.
3. **Çözüm Kalitesi ve Genişletilebilirlik:**
   - Uygulama `100.000` kaydı sıralayıp tüm IP'lerdeki anomalileri ~13 milisaniyede tespit edebilmekte, bu da gerçek zamanlıya yakın (near-real-time) SOC/SIEM analizleri için yüksek ölçeklenebilirlik sunmaktadır.

---

## 7. Modüler Kod Mimarisi ve Sunum Özeti

```text
siber_guvenlik_log_analizi/
├── include/
│   ├── log_types.h      # LogRecord, LogDataset, RangeQueryResult, SuspiciousPeriod
│   ├── algorithms.h     # Merge Sort, Linear Search, Binary Search, Sliding Window
│   ├── log_io.h         # CSV okuma/yazma ve deterministik sentetik log üretici
│   ├── metrics.h        # Yüksek çözünürlüklü zamanlayıcı ve dinamik bellek izleyici
│   ├── benchmark.h      # 100..100.000 kayıt performans ve çoklu sorgu deney modülü
│   └── tests.h          # Otomatik birim ve doğruluk test paketi
├── src/
│   ├── main.c           # Etkileşimli Türkçe menü + komut satırı arayüzü (CLI)
│   ├── log_types.c      # IPv4 & taşınabilir UTC ISO-8601 dönüştürücüler
│   ├── algorithms.c     # Tüm algoritmaların sıfırdan C11 implementasyonu
│   ├── log_io.c         # CSV I/O ve saldırı enjeksiyonlu veri üretici
│   ├── metrics.c        # QueryPerformanceCounter ve exact heap byte tracker
│   ├── benchmark.c      # Deney çalıştırıcı ve CSV raporlayıcı
│   └── tests.c          # 5 test grubu (kararlılık, eşdeğerlik, brute-force oracle, leak)
├── data/
│   └── sample_access.csv        # 10.000 kayıttan oluşan örnek web sunucusu log dosyası
├── results/
│   ├── benchmark_results.csv    # Ana deney sonuç tablosu
│   └── query_scaling.csv        # N=50.000 sorgu ölçeklenme tablosu
├── CMakeLists.txt       # CLion / CMake derleme yapılandırması
├── Makefile             # GNU Make derleme dosyası
├── build.bat            # Windows tek tıkla derleme betiği
├── README.md            # Derleme ve kullanım kılavuzu
└── RAPOR.md             # Bu dönem projesi raporu
```
