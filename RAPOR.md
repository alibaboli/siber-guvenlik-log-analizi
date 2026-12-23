# BMT317 – Algoritmalar Dönem Projesi Raporu

**Üniversite:** Gazi Üniversitesi – Teknoloji Fakültesi  
**Bölüm:** Bilgisayar Mühendisliği  
**Ders:** 2026–2027 BMT317 – Algoritmalar  
**Öğretim Üyesi:** Doç. Dr. Adem Tekerek  
**Hazırlayanlar:** Yiğit Mert Demir (24181616022), Ali Talha Özel (24181616061)  
**Proje Konusu:** Siber Güvenlik Log Analizi ve Kısa Süreli Yoğun İstek (Burst/Flood) Takibi  
**Programlama Dili:** C (ISO C11)  

---

## 1. Problem Tanımı, Amaç ve Özgünlük

### 1.1. Problem Tanımı
Modern web sunucuları, ters vekil (reverse proxy) katmanları ve güvenlik duvarları saniyede binlerce erişim kaydı (access log) üretmektedir. Siber güvenlik açısından en kritik tehdit sınıflarından biri, belirli bir IP adresinden **kısa bir zaman penceresi içinde anormal yoğunlukta istek gönderilmesi** ile karakterize edilen saldırılardır:
- **HTTP Flood / DoS Saldırıları:** Kısa sürede aşırı sayıda istek göndererek servis kapasitesini tüketme.
- **Kaba Kuvvet (Brute-Force) Parola Denemeleri:** `/login` gibi kimlik doğrulama uç noktalarına saniyeler içinde onlarca `POST` isteği gönderme.
- **Dizin Tarama ve API Kazıma (Scraping):** `/admin`, `/api/v1/export` gibi kaynakları yüksek hızda tarama.

Gerçek üretim ortamlarında farklı sunucu düğümlerinden veya yük dengeleyicilerden toplanan erişim kayıtları her zaman kronolojik sırada gelmeyebilir. Ayrıca bir güvenlik analistinin belirli bir zaman aralığındaki kayıtları hızlıca sorgulaması ve belirli bir IP (veya tüm IP'ler) için $W$ saniyelik kayan pencere içinde $T$ yoğunluk eşiğine ulaşan dönemleri düşük gecikme ve düşük bellek maliyetiyle tespit etmesi gerekir. Tespit edilen olay sayısı analistin ayırabileceği süreyi aştığında ise hangi olayların önce inceleneceğine karar verilmelidir.

### 1.2. Projenin Amacı
Bu projede, C programlama dili kullanılarak dış kütüphane bağımlılığı olmadan çalışan, modüler bir **Siber Güvenlik Log Analiz Uygulaması** geliştirilmiştir. Uygulama:
1. Zaman damgası, IPv4 adresi, HTTP metodu, uç nokta ve durum kodu içeren log kayıtlarını CSV formatında okuyabilir veya gerçekçi saldırı senaryoları içeren sentetik log verileri üretebilir.
2. Sırasız log kayıtlarını sıfırdan kodlanmış **Merge Sort** ile zaman sırasına dizer.
3. Kullanıcının seçtiği `[başlangıç, bitiş]` zaman aralığı (ve isteğe bağlı IP filtresi) için **Linear Search** ve **Binary Search** algoritmalarını ayrı ayrı çalıştırarak **sonuç doğruluğunu birebir doğrular** ve çalışma sürelerini karşılaştırır.
4. **Sliding Window (Kayan Pencere)** algoritmasıyla $W$ saniyelik pencerede istek sayısı eşik değeri $T$'ye ulaşan veya aşan şüpheli dönemleri tespit eder, çakışan pencereleri anlamlı saldırı dönemleri halinde birleştirerek zirve ve toplam istek sayılarını raporlar.
5. Tespit edilen dönemleri, analistin sınırlı inceleme süresine göre **0/1 Knapsack (Dinamik Programlama)** ile önceliklendirir ve optimal sonucu **Greedy** yaklaşımla karşılaştırır.
6. `100`, `1.000`, `5.000`, `10.000`, `50.000` ve ölçeklenebilirlik testi için `100.000` kayıt boyutlarında sıralama süresi, bellek kullanımı, tek sorgu ve çoklu sorgu ($Q=100, Q=1000$) senaryolarını deneysel olarak ölçer; ayrıca Sliding Window'un ölçeklenmesini, Knapsack çözümlerini ve tespit kalitesini ayrı deneylerle inceler.

### 1.3. Özgün Tasarım Özellikleri
- **Kompakt Bellek Temsili:** IPv4 adresleri metin yerine 32-bit işaretsiz tam sayı (`uint32_t`) ve zaman damgaları 64-bit Unix epoch (`int64_t`) olarak tutulur; tek bir `LogRecord` yapısı tam olarak **80 byte** kaplar.
- **Çakışan Şüpheli Pencerelerin Birleştirilmesi:** Sliding Window yalnızca ham tetikleme noktalarını dökmek yerine, ortak istek paylaşan ardışık şüpheli pencereleri tek bir `SuspiciousPeriod` olayı olarak gruplar; dönem başlangıç/bitişi, en yoğun pencere (peak) istek sayısı ve toplam istek sayısını birlikte sunar.
- **Tek IP ve Tüm IP Tarama Modu:** Kullanıcı belirli bir IP adresini sorgulayabileceği gibi, `ALL` seçeneği ile zaman dilimindeki tüm IP adreslerini özel `(ip, timestamp)` Merge Sort + Sliding Window hattıyla otomatik tarayabilir.
- **Deterministik Saldırı Enjeksiyonu (Ground Truth):** Sentetik log üreteci deterministik xorshift32 PRNG kullanır ve bilinen saldırı dönemlerini enjekte eder. Böylece deney verileri tekrarlanabilir olur ve tespit sonuçları gerçek saldırı listesiyle karşılaştırılabilir.
- **Sınırlı Analist Süresine Göre Önceliklendirme:** Uygulama yalnızca şüpheli dönemleri listelemekle kalmaz; verilen süre bütçesi içinde toplam önemi en yüksek olay kümesini de önerir.

---

## 2. Algoritma Seçimi, Tasarımı ve Farklı Yaklaşımlar

Yönergenin 5. bölümü uyarınca **en az üç farklı algoritma**, **en az iki algoritma tasarım yaklaşımı** kullanılmış ve iki alt problem birden fazla yöntemle çözülmüştür: **zaman aralığı sorgusu** Linear Search ve Binary Search ile, **olay önceliklendirme** Dinamik Programlama ve Greedy ile.

| Algoritma | Tasarım Yaklaşımı | Görevi | Kod Konumu |
|---|---|---|---|
| **Merge Sort** | Böl ve Yönet (Divide & Conquer) + Sıralama | Log kayıtlarını zaman damgasına (ve çoklu IP taramada `(ip, timestamp)` ikilisine) göre kararlı (stable) sıralama | `src/algorithms.c` |
| **Linear Search** | Arama / Doğrusal Tarama (Brute-Force) | Sırasız veya sıralı dizide `[t_start, t_end]` aralığındaki kayıtları tek geçişte bulma | `src/algorithms.c` |
| **Binary Search** (`lower_bound`, `upper_bound`) | Böl ve Yönet (Divide & Conquer) + Arama | Sıralı dizide `[t_start, t_end]` alt ve üst sınır indekslerini logaritmik zamanda bulma | `src/algorithms.c` |
| **Sliding Window** (Two Pointers) | Kayan Pencere / İki İşaretçi | Zaman sıralı isteklerde $W$ saniyelik aralıkta $\ge T$ istek içeren şüpheli dönemleri doğrusal zamanda tespit etme | `src/algorithms.c` |
| **0/1 Knapsack** | Dinamik Programlama (Tabulation) | Süre bütçesini aşmadan toplam önemi en yüksek olay kümesini optimal olarak seçme | `src/triage.c` |
| **Oran Tabanlı Seçim** | Açgözlü (Greedy) | Aynı seçim problemini önem/süre oranına göre yaklaşık çözme | `src/triage.c` |
| **Alt Küme Taraması** | Kaba Kuvvet (Doğrulama Amaçlı) | $O(2^p \cdot p)$ ile Knapsack DP sonucunun optimal olduğunu test etme | `src/triage.c` |
| **Brute-Force Window Oracle** | Kaba Kuvvet (Doğrulama Amaçlı) | $O(m^2)$ referans hesaplama ile Sliding Window çıktılarının doğruluğunu test etme | `src/algorithms.c` |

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

### 2.4. Olay Önceliklendirme: 0/1 Knapsack (Dinamik Programlama)
**Problem.** Sliding Window $p$ adet şüpheli dönem bulur; analistin ise yalnızca $B$ dakikası vardır. Bir olay ya tamamen incelenir ya da hiç incelenmez. Amaç, toplam süre $B$'yi aşmadan toplam önem puanını en büyük yapmaktır. Bu, 0/1 Knapsack problemidir: olaylar eşyalara, inceleme süresi ağırlığa, önem puanı değere, $B$ ise çanta kapasitesine karşılık gelir.

**Puanlama modeli.** Aşağıdaki katsayılar bu proje için seçilmiş varsayımlardır, gerçek SOC verisinden türetilmemiştir:
- `önem = zirve istek + 2 × reddedilen istek` (401, 403 ve 429 yanıtları)
- `süre = 5 + ⌈toplam istek / 5⌉` dakika

**Alt problem ve yineleme bağıntısı.** $dp[i][b]$, ilk $i$ olay ve $b$ dakika ile elde edilebilecek en yüksek önem puanıdır ($s_i$: önem, $c_i$: süre):

$$dp[0][b] = 0$$
$$dp[i][b] = \begin{cases} dp[i-1][b] & c_i > b \\ \max(dp[i-1][b],\; s_i + dp[i-1][b-c_i]) & c_i \le b \end{cases}$$

**Neden dinamik programlama uygundur?**
- **Optimal alt yapı:** Optimal çözüm $i$. olayı içeriyorsa, kalan seçim de $b - c_i$ dakika için optimal olmalıdır; aksi halde daha iyisiyle değiştirilebilirdi.
- **Çakışan alt problemler:** Farklı seçimler aynı $(i, b)$ durumuna ulaşır. Tablo her durumu bir kez hesapladığı için $2^p$ alt kümenin tek tek denenmesi gerekmez.

**Uygulama.** Tablo aşağıdan yukarıya doldurulur (tabulation). Seçilen olaylar, tablonun son satırından geriye gidilerek bulunur: $dp[i][b] \ne dp[i-1][b]$ ise $i$. olay seçilmiştir. Bütçe toplam süreden büyükse tablo toplam süreye kadar küçültülür.

**Greedy karşılaştırması.** Greedy, olayları önem/süre oranına göre Merge Sort ile sıralar ve sığanları sırayla seçer. Kesirli Knapsack'te bu yöntem optimaldir; 0/1 Knapsack'te olaylar bölünemediği için optimal sonuç garanti edilmez.

### 2.5. Hazır Fonksiyonların Gerekçelendirilmesi
Algoritmaların temel mantığının tamamı (sıralama, ikili arama, doğrusal arama, kayan pencere, knapsack, tarih/IP ayrıştırma ve deterministik PRNG) sıfırdan C dilinde kodlanmıştır. Standart C kütüphanesindeki `qsort` ve `bsearch` fonksiyonları **kesinlikle kullanılmamıştır**. Yalnızca işletim sistemi ve dil temel hizmetleri için gereken aşağıdaki standart işlevler kullanılmıştır:
- Bellek yönetimi ve blok kopyalama: `malloc`, `realloc`, `free` (özel `tracked_*` bellek izleyici sarmalayıcısı içinde), `memcpy`, `memmove`, `memset`.
- Metin işleme ve sayı dönüşümü: `strlen`, `strcmp`, `strncmp`, `strcpy`, `strncpy`, `isspace`, `atoi`, `strtoll`.
- Matematik: `ceil` (yalnızca başabaş noktasını yukarı yuvarlamak için).
- Dosya ve konsol G/Ç: `fopen`, `fclose`, `remove`, `fgets`, `feof`, `fprintf`, `printf`, `sscanf`, `snprintf`.
- Yüksek çözünürlüklü zaman ölçümü: Windows `QueryPerformanceCounter` / POSIX `clock_gettime`.

Tarih ile Unix zamanı arasındaki gün dönüşümünde Howard Hinnant'ın yayımlanmış `days_from_civil` / `civil_from_days` algoritmaları C diline uyarlanmıştır (`src/log_types.c`).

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
| **Knapsack DP** | $\Theta(p \cdot B)$ | $\Theta(p \cdot B)$ | $\Theta(p \cdot B)$ | $O(p \cdot B)$ | $p$: olay sayısı, $B$: bütçe (dk); optimal |
| **Knapsack Greedy** | $\Theta(p \log p)$ | $\Theta(p \log p)$ | $\Theta(p \log p)$ | $O(p)$ | Optimal garantisi yok |
| **Knapsack Kaba Kuvvet** | $\Theta(2^p \cdot p)$ | $\Theta(2^p \cdot p)$ | $\Theta(2^p \cdot p)$ | $O(p)$ | Yalnızca $p \le 20$ için doğrulama |

*\* Çıktı olarak döndürülen eşleşen kayıt veya şüpheli dönem dizileri hariç ek çalışma belleğidir.*

### Matematiksel Türetmeler
1. **Merge Sort:** Her seviyede problem iki eşit alt probleme bölünür ve birleştirme doğrusal zaman alır:
   $$T(n) = 2T(n/2) + \Theta(n)$$
   Master Teoremi (Durum 2: $a=2, b=2, f(n)=\Theta(n^{\log_2 2})$) gereği $T(n) = \Theta(n \log n)$ olur. En kötü durumda dahi performansı bozulmaz (Quick Sort'un $O(n^2)$ riskini taşımaz).
2. **Binary Search:** Her karşılaştırmada arama uzayı yarıya iner:
   $$T(n) = T(n/2) + O(1) \implies O(\log_2 n)$$
   `lower_bound` ve `upper_bound` birlikte en fazla $2\lceil \log_2(n+1) \rceil$ karşılaştırma yapar (örneğin $n = 100.000$ için deneysel ölçülen karşılaştırma sayısı yalnızca **33**'tür).
3. **Sliding Window:** `right` işaretçisi $0$'dan $m-1$'e tam $m$ adım ilerler; `left` işaretçisi asla geri gitmediği için toplamda en fazla $m$ kez artar. İç `while` döngüsü tüm çalıştırma boyunca toplam $O(m)$ kez döner; dolayısıyla amortize ve en kötü durum zaman karmaşıklığı kesin olarak $O(m)$'dir.
   Dönem kapatılırken reddedilen istekler ayrıca sayılır; dönemler ortak kayıt içermediği için bu ek geçiş de toplam $O(m)$'dir.
4. **Knapsack DP:** Tabloda $(p+1)(B+1)$ hücre vardır ve her hücre $O(1)$ sürede hesaplanır; geri izleme $O(p)$ adımdır. Toplam zaman ve bellek $\Theta(p \cdot B)$ olur. Bu karmaşıklık **sözde-polinomdur** (pseudo-polynomial): $B$'nin sayısal değerine bağlıdır, bit uzunluğuna göre üsteldir. Bütçe dakika cinsinden küçük bir sayı olduğu için pratikte sorun oluşturmaz.
5. **Bellek Karmaşıklığı:** `sizeof(LogRecord) = 80` byte olduğu için $n$ kayıtlık ana veri seti $80n$ byte, Merge Sort yardımcı dizisi ise ek $80n$ byte kullanır. Örneğin $n = 50.000$ için ana veri seti `3.906,25 KB` (~3,81 MB), Merge Sort sırasında tepe bellek `7.812,50 KB` (~7,63 MB) olur.

---

## 4. Doğruluk Analizi ve Test Sonuçları

Uygulama içindeki otomatik test paketi (`log_analyzer.exe --test`) 6 test grubunun tamamını geçmektedir (6/6 geçti, 0 başarısız):

1. **Merge Sort Sınır Durumları ve Kararlılık Testi:** Boş dizi, tek eleman, ters sıralı dizi ve tekrarlı zaman damgalarına sahip dizide `orig_index` sırasının korunduğu doğrulanmıştır.
2. **Linear Search vs Binary Search Eşdeğerlik Testi:** Sol/sağ dış sınırlar, ters aralık (`start > end`), tekrarlı tek zaman damgası, IP filtreli ve tüm dizi sorgularında her iki algoritmanın **birebir aynı kayıtları** döndürdüğü doğrulanmıştır. Benchmark sırasında da 6 veri boyutunun her birinde 1.000 sorgu (toplam 6.000 sorgu) çalıştırılmış ve dönen kayıtlar tek tek karşılaştırılarak tamamında eşleşme görülmüştür.
3. **Sliding Window Sınır ve $O(m^2)$ Brute-Force Doğrulaması:** Tam pencere sınırı (`dt == W` dahil, `dt == W + 1` hariç), ayrık dönemlerin ayrı raporlanması, çakışan pencerelerin birleştirilmesi ve zirve/tetikleme sayılarının $O(m^2)$ referans kaba kuvvet çözümüyle birebir örtüştüğü doğrulanmıştır.
4. **Sentetik Gerçek-Zemin (Ground Truth) Saldırı Tespiti:** 10.000 kayıttan oluşan sentetik veri setine enjekte edilen 4 saldırı döneminin tamamı (4/4) doğru IP ve zaman aralıklarıyla tespit edilmiş, yanlış alarm üretilmemiştir. Bu sonuç yalnızca bu veri setinin seyrek normal trafiği için geçerlidir; daha zor koşullardaki sonuçlar Bölüm 5.8'dedir.
5. **Knapsack DP Testi:** Boş liste, sıfır bütçe, çok büyük bütçe ve Greedy'nin yanıldığı bilinen bir örnek denenmiştir. Ayrıca 500 rastgele örnekte DP'nin toplam önem puanı, tüm alt kümeleri deneyen kaba kuvvet çözümüyle aynı çıkmıştır.
6. **CSV Bütünlüğü ve Bellek Sızıntısı Kontrolü:** 250 kaydın CSV'ye yazılıp geri okunmasında sıfır veri kaybı ve özel `MemoryTracker` ile tüm test sonunda izlenen tüm bellek tahsislerinin serbest bırakıldığı (**0 byte sızıntı**) doğrulanmıştır.

### Örnek Uygulama Çıktısı (`data/sample_access.csv`, 10.000 Kayıt)

**Senaryo A — Dar Zaman Aralığında Tek IP Analizi (`192.168.1.45`, `08:14:00 .. 08:16:00`, $W=10\text{ sn}$, Eşik $\ge 15$):**
- **Merge Sort:** `0,8813 ms` | `120.410` karşılaştırma | `781,25 KB` ek bellek
- **Linear Search:** `45` kayıt | `0,015300 ms` | `10.000` karşılaştırma
- **Binary Search:** `45` kayıt | `0,002800 ms` | `218` karşılaştırma (**5,46x hızlanma**, birebir eşit). Bu tek seferlik bir ölçümdür; ortalama süreler Bölüm 5'tedir.
- **Sliding Window (`0,0012 ms`):** `192.168.1.45` için `2026-12-21 08:15:00 .. 08:15:08` döneminde zirve **45 istek** (Brute-Force Login saldırısı) tespit edildi.

**Senaryo B — Tüm 2 Saatlik Pencerede Tüm IP Taraması (`ALL`, `08:00:00 .. 10:00:00`, $W=10\text{ sn}$, Eşik $\ge 15$):**

| # | Şüpheli IP | Dönem Başlangıç | Dönem Bitiş | Zirve ($W=10$ sn) | Toplam İstek | Tetikleme |
|---|---|---|---|---:|---:|---:|
| 1 | `10.0.5.99` | 2026-12-21 08:45:00 | 2026-12-21 08:45:10 | 60 | 60 | 46 |
| 2 | `172.16.42.77` | 2026-12-21 09:20:00 | 2026-12-21 09:20:09 | 85 | 85 | 71 |
| 3 | `192.168.1.45` | 2026-12-21 08:15:00 | 2026-12-21 08:15:08 | 45 | 45 | 31 |
| 4 | `192.168.1.45` | 2026-12-21 09:30:00 | 2026-12-21 09:30:07 | 40 | 40 | 26 |

**Senaryo C — Senaryo B'deki Olayların 30 Dakikalık Bütçeyle Önceliklendirilmesi:**

| # | Şüpheli IP | Süre (dk) | Önem | Önem/Süre | DP | Greedy |
|---|---|---:|---:|---:|:---:|:---:|
| 1 | `10.0.5.99` | 17 | 180 | 10,59 | Seçildi | – |
| 2 | `172.16.42.77` | 22 | 255 | 11,59 | – | Seçildi |
| 3 | `192.168.1.45` (08:15) | 14 | 135 | 9,64 | – | – |
| 4 | `192.168.1.45` (09:30) | 13 | 120 | 9,23 | Seçildi | – |
| | **Toplam** | | | | **30 dk, 300 puan** | **22 dk, 255 puan** |

Greedy, oranı en yüksek olan 2. olayı seçer; kalan 8 dakikaya başka olay sığmaz. DP ise 1. ve 4. olayları birlikte seçerek bütçenin tamamını kullanır. Bu örnekte Greedy optimalin **%15 altında** kalır.

---

## 5. Deney Koşulları ve Performans Karşılaştırmaları

### 5.1. Deney Ortamı ve Metodoloji
- **Derleyici ve Bayraklar:** GCC 15.2.0 (MSYS2 UCRT64), `-std=c11 -O2 -Wall -Wextra -Wpedantic` (0 uyarı, 0 hata)
- **Donanım:** Intel Core i7-13700H (14 çekirdek), 32 GB RAM; program tek iş parçacığında çalışır
- **İşletim Sistemi:** Windows 11 Pro x64
- **Zaman Ölçümü:** Windows `QueryPerformanceCounter` (mikrosaniye altı çözünürlük). Küçük veri boyutlarında ölçüm gürültüsünü engellemek için Merge Sort 5–30 kez, Binary Search 50.000 sorgu (1.000 sorgu × 50 tekrar) ile ölçülüp ortalaması alınmıştır. $Q = 1$ değerleri 1.000 sorgunun ortalamasıdır; $Q = 100$ sütunları ve Tablo 4 bu ortalamadan hesaplanmıştır, ayrıca ölçülmemiştir. Süreler işlemci yüküne ve frekansına göre çalıştırmadan çalıştırmaya değişebilir.
- **Sayım Sorguları:** Tablo 1, 2 ve 4'teki sorgular yalnızca eşleşen kayıtları sayar. Kayıtların kopyalandığı sorgularda Binary Search'e $O(k)$ maliyet eklenir ve hızlanma daha düşük olur.
- **Veri Büyüklükleri:** Yönergede önerilen `100`, `1.000`, `5.000`, `10.000`, `50.000` ve ölçeklenebilirlik doğrulaması için `100.000` sırasız web erişim kaydı.
- **Sorgu Parametreleri:** 2 saatlik log aralığı içinde 60 saniyelik 1.000 rastgele (deterministik tohumlu) zaman aralığı sorgusu; Sliding Window için $W = 10\text{ sn}$ ve eşik $T = 10$ istek.
- **Ham Veri Dosyaları:** `results/` klasöründeki `benchmark_results.csv`, `query_scaling.csv`, `window_scaling.csv`, `knapsack_results.csv` ve `detection_quality.csv`.

### 5.2. Tablo 1 — Veri Boyutuna Göre Sıralama, Bellek ve Tek Sorgu ($Q = 1$) Performansı

| $N$ (Kayıt) | Veri Belleği (KB) | Merge Ek Bellek (KB) | Merge Sort (ms) | Linear $Q=1$ (ms) | Binary $Q=1$ (ms) | Sort + Binary $Q=1$ (ms) | Hızlanma (Lin/Bin) | Doğruluk |
|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| 100 | 7,81 | 7,81 | 0,0022 | 0,000088 | 0,000054 | 0,0023 | 1,6x | EVET |
| 1.000 | 78,12 | 78,12 | 0,0375 | 0,001289 | 0,000104 | 0,0376 | 12,4x | EVET |
| 5.000 | 390,62 | 390,62 | 0,3657 | 0,009787 | 0,000142 | 0,3658 | 68,9x | EVET |
| 10.000 | 781,25 | 781,25 | 1,0360 | 0,020749 | 0,000152 | 1,0362 | 136,5x | EVET |
| 50.000 | 3.906,25 | 3.906,25 | 5,8864 | 0,110816 | 0,000217 | 5,8866 | 510,7x | EVET |
| 100.000 | 7.812,50 | 7.812,50 | 11,9574 | 0,223280 | 0,000234 | 11,9577 | 954,2x | EVET |

### 5.3. Tablo 2 — Çoklu Sorgu ($Q = 100$ ve $Q = 1000$) & Başabaş Noktası ($Q^*$)

| $N$ (Kayıt) | Linear $Q=100$ (ms) | Sort + Binary $Q=100$ (ms) | Linear $Q=1000$ (ms) | Yalnız Binary $Q=1000$ (ms) | Sort + Binary $Q=1000$ (ms) | $Q=1000$ Toplam Hızlanma | Başabaş $Q^*$ |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 0,0088 | 0,0077 | 0,0883 | 0,0543 | 0,0565 | 1,56x | 66 |
| 1.000 | 0,1289 | 0,0478 | 1,2889 | 0,1037 | 0,1412 | 9,13x | 32 |
| 5.000 | 0,9787 | 0,3798 | 9,7873 | 0,1416 | 0,5073 | 19,29x | 38 |
| 10.000 | 2,0749 | 1,0513 | 20,7488 | 0,1522 | 1,1882 | 17,46x | 51 |
| 50.000 | 11,0816 | 5,9081 | 110,8161 | 0,2172 | 6,1036 | 18,16x | 54 |
| 100.000 | 22,3280 | 11,9808 | 223,2800 | 0,2340 | 12,1914 | 18,31x | 54 |

### 5.4. Tablo 3 — Karşılaştırma Sayıları ve Sliding Window Performansı

| $N$ (Kayıt) | Merge Sort Karşılaştırma | Linear Karşılaştırma | Binary Karşılaştırma | Sliding Window Tek IP (ms) | Sliding Window Tüm IP (ms) | Tespit Edilen Dönem |
|---:|---:|---:|---:|---:|---:|---:|
| 100 | 543 | 100 | 13 | 0,000150 | 0,0027 | 2 |
| 1.000 | 8.725 | 1.000 | 19 | 0,000295 | 0,1179 | 3 |
| 5.000 | 55.220 | 5.000 | 24 | 0,000284 | 0,4327 | 4 |
| 10.000 | 120.390 | 10.000 | 26 | 0,000352 | 0,9123 | 4 |
| 50.000 | 718.285 | 50.000 | 31 | 0,000306 | 6,2036 | 4 |
| 100.000 | 1.536.463 | 100.000 | 33 | 0,000299 | 12,7330 | 4 |

### 5.5. Tablo 4 — $N = 50.000$ İçin Sorgu Sayısına ($Q$) Göre Toplam Maliyet Analizi

| Sorgu Sayısı ($Q$) | Linear Search Toplam (ms) | Merge Sort + Binary Search Toplam (ms) | Yalnız Binary Search (ms) | Daha Hızlı Yaklaşım |
|---:|---:|---:|---:|---|
| 1 | **0,1108** | 5,8866 | 0,0002 | Linear Search |
| 5 | **0,5541** | 5,8875 | 0,0011 | Linear Search |
| 10 | **1,1082** | 5,8886 | 0,0022 | Linear Search |
| 25 | **2,7704** | 5,8918 | 0,0054 | Linear Search |
| 50 | **5,5408** | 5,8973 | 0,0109 | Linear Search |
| 100 | 11,0816 | **5,9081** | 0,0217 | Merge Sort + Binary Search |
| 250 | 27,7040 | **5,9407** | 0,0543 | Merge Sort + Binary Search |
| 500 | 55,4081 | **5,9950** | 0,1086 | Merge Sort + Binary Search |
| 1.000 | 110,8161 | **6,1036** | 0,2172 | Merge Sort + Binary Search |
| 2.000 | 221,6322 | **6,3208** | 0,4344 | Merge Sort + Binary Search |

### 5.6. Tablo 5 — Sliding Window'un $m$'ye Göre Ölçeklenmesi

Tablo 3'teki tek IP süresi $O(m)$ için kanıt değildir, çünkü $N \ge 1.000$ iken saldırgan IP'nin kayıt sayısı hep $m = 85$'tir. Bu nedenle $m$'nin gerçekten büyüdüğü ayrı bir deney yapılmıştır (tek IP, istekler arası 0–3 sn, $W = 10$ sn, $T = 10$). Kaba kuvvet $m = 100.000$ için çalıştırılmamıştır.

| $m$ | Sliding Window (ms) | Kayıt Başına (ns) | Kaba Kuvvet $O(m^2)$ (ms) | Bulunan Dönem | Doğruluk |
|---:|---:|---:|---:|---:|:---:|
| 100 | 0,000267 | 2,67 | 0,0022 | 3 | EVET |
| 1.000 | 0,001957 | 1,96 | 0,1326 | 27 | EVET |
| 5.000 | 0,009095 | 1,82 | 3,7206 | 130 | EVET |
| 10.000 | 0,043899 | 4,39 | 15,6311 | 269 | EVET |
| 50.000 | 0,367735 | 7,35 | 1.115,2373 | 1.395 | EVET |
| 100.000 | 0,702065 | 7,02 | – | 2.771 | – |

### 5.7. Tablo 6 — Olay Önceliklendirme: DP, Greedy ve Kaba Kuvvet

Her satır 30 rastgele olay kümesinin ortalamasıdır. Olaylar 15–200 istek içerir ve Bölüm 2.4'teki puanlama modeliyle öğelere çevrilir. İlk sekiz satırda $p$, son dört satırda $B$ değişir.

| $p$ | $B$ (dk) | DP (ms) | Greedy (ms) | Kaba Kuvvet (ms) | DP Tablosu (KB) | Greedy'nin Optimal Olduğu Örnek | Ortalama Fark | En Büyük Fark |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 120 | 0,0014 | 0,0004 | 0,0281 | 10,40 | 20/30 | %1,37 | %7,29 |
| 15 | 120 | 0,0020 | 0,0006 | 1,2024 | 15,12 | 16/30 | %0,84 | %4,50 |
| 20 | 120 | 0,0059 | 0,0021 | 44,1863 | 19,85 | 17/30 | %0,75 | %4,02 |
| 50 | 120 | 0,0082 | 0,0019 | – | 48,21 | 12/30 | %1,58 | %6,14 |
| 100 | 120 | 0,0124 | 0,0040 | – | 95,48 | 9/30 | %1,32 | %5,25 |
| 500 | 120 | 0,0475 | 0,0285 | – | 473,60 | 12/30 | %1,62 | %4,84 |
| 1.000 | 120 | 0,0908 | 0,0618 | – | 946,26 | 9/30 | %1,58 | %4,00 |
| 5.000 | 120 | 0,9605 | 0,3307 | – | 4.727,51 | 5/30 | %1,77 | %5,53 |
| 1.000 | 60 | 0,0549 | 0,0555 | – | 477,04 | 12/30 | %1,82 | %6,95 |
| 1.000 | 240 | 0,3890 | 0,0549 | – | 1.884,70 | 3/30 | %0,95 | %2,33 |
| 1.000 | 480 | 0,7643 | 0,0550 | – | 3.761,57 | 5/30 | %0,47 | %1,03 |
| 1.000 | 960 | 1,4152 | 0,0530 | – | 7.515,32 | 2/30 | %0,30 | %0,68 |

*Fark: Greedy'nin toplam öneminin DP'nin bulduğu optimal değerin yüzde kaç altında kaldığı. $p \le 20$ satırlarında DP sonucu tüm örneklerde kaba kuvvetle aynıdır.*

### 5.8. Tablo 7 — Tespit Kalitesi: Pencere ve Eşik Seçiminin Etkisi

Bu deneyde 20 farklı veri seti kullanılmıştır. Her birinde yaklaşık 10.000 normal kayıt ve standart 4 saldırıya ek olarak şunlar vardır:
- **2 zayıf saldırı:** 8 saniyede 12 parola denemesi ve 2 saniyede bir istek atan yavaş parola denemesi (60 istek).
- **5 yoğun meşru istemci:** 3 saniyede 20 dosya yükleyen 3 tarayıcı, saniyede 1 istek atan bir izleme servisi ve 30 saniyede 40 istek üreten, NAT arkasındaki bir ofis.

| $W$ (sn) | Eşik $T$ | Yakalanan Saldırı | Kaçan | Yanlış Alarm | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 5 | 10 | 80/120 | 40 | 60 | 0,571 | 0,667 | 0,615 |
| 5 | 15 | 80/120 | 40 | 60 | 0,571 | 0,667 | 0,615 |
| 5 | 20 | 80/120 | 40 | 60 | 0,571 | 0,667 | 0,615 |
| 5 | 30 | 80/120 | 40 | 0 | 1,000 | 0,667 | 0,800 |
| 10 | 10 | 100/120 | 20 | 100 | 0,500 | 0,833 | 0,625 |
| 10 | 15 | 80/120 | 40 | 80 | 0,500 | 0,667 | 0,571 |
| 10 | 20 | 80/120 | 40 | 60 | 0,571 | 0,667 | 0,615 |
| 10 | 30 | 80/120 | 40 | 0 | 1,000 | 0,667 | 0,800 |
| 30 | 10 | 120/120 | 0 | 100 | 0,545 | 1,000 | 0,706 |
| 30 | 15 | 100/120 | 20 | 100 | 0,500 | 0,833 | 0,625 |
| 30 | 20 | 80/120 | 40 | 100 | 0,444 | 0,667 | 0,533 |
| 30 | 30 | 80/120 | 40 | 40 | 0,667 | 0,667 | 0,667 |

---

## 6. Sonuçların Değerlendirilmesi ve Ölçeklenebilirlik

1. **Tek Sorgu ve Çoklu Sorgu Ödünleşimi:**
   - Veri sırasızsa ve yalnızca **tek sorgu ($Q=1$)** yapılacaksa Linear Search avantajlıdır ($N=50.000$'de `0,111 ms` ve `5,887 ms`). Merge Sort'un ön maliyeti tek sorguda karşılanamaz.
   - Log analizinde aynı veri üzerinde çok sayıda sorgu yapılır. Sıralamanın kendini karşıladığı başabaş noktası şöyle hesaplanır:
     $$Q^* = \left\lceil \frac{T_{\text{sort}}}{T_{\text{linear}} - T_{\text{binary}}} \right\rceil$$
   - Bu deneyde $Q^*$ **32–66 sorgu** aralığındadır. $N \ge 5.000$ ve $Q = 1000$ için `Merge Sort + Binary Search`, sıralama süresi dahil Linear Search'ten yaklaşık **17–19 kat** hızlıdır. Sıralama süresi hariç tutulduğunda, $N = 100.000$'de tek bir sayım sorgusu ortalama **954 kat** hızlıdır.
2. **Teori ve Deney Uyumu:**
   - Binary Search karşılaştırma sayısı, $N$ 1.000 kat artarken `13`'ten `33`'e çıkmıştır; bu, $2\lceil\log_2(n+1)\rceil$ üst sınırıyla uyumludur.
   - Merge Sort süresi $N = 50.000 \to 100.000$ geçişinde `5,89 ms`'den `11,96 ms`'ye çıkmıştır (~2,03 kat). $n \log n$ için beklenen artış ~2,13 kattır.
   - Sliding Window, $m$ 50.000'den 100.000'e iki katına çıkınca `0,368 ms`'den `0,702 ms`'ye çıkmıştır (~1,91 kat); bu, doğrusal artışla uyumludur. Kayıt başına süre küçük $m$'de ~2 ns, büyük $m$'de ~7 ns'dir. Bunun olası nedeni verinin işlemci önbelleğine sığmamasıdır (kayıt başına 80 byte). $m = 50.000$'de kaba kuvvet `1.115 ms` sürmüştür, yani Sliding Window yaklaşık 3.000 kat hızlıdır.
   - Knapsack DP süresi, $p = 1.000$ iken $B = 240 \to 960$ geçişinde (4 kat) `0,39 ms`'den `1,42 ms`'ye çıkmıştır (~3,6 kat); $\Theta(p \cdot B)$ ile uyumludur. Kaba kuvvet ise $p$ 15'ten 20'ye çıkınca ~37 kat yavaşlamıştır.
3. **Optimal Çözüme Uzaklık (DP ve Greedy):**
   - Greedy, satır ortalamalarına göre optimalin %0,3–%1,8 altında kalmıştır; rastgele örneklerdeki en büyük fark %7,3'tür. Olay sayısının az olduğu Senaryo C'de ise fark %15'tir.
   - Greedy büyük $p$ ve $B$ değerlerinde daha hızlıdır ve çok daha az bellek kullanır. Ancak DP, $p = 5.000$ olayda bile `0,96 ms` sürdüğü için bu uygulamada optimal çözümü tercih etmek mantıklıdır.
4. **Tespit Kalitesi:**
   - Pencere ve eşik seçimi, kaçan saldırılar ile yanlış alarmlar arasında bir ödünleşimdir. $W = 10, T = 30$ hiç yanlış alarm üretmemiş, ancak iki zayıf saldırıyı da kaçırmıştır (recall 0,667).
   - $W = 30, T = 10$ tüm saldırıları yakalamış, fakat beş meşru istemcinin tamamı için yanlış alarm vermiştir (precision 0,545).
   - Varsayılan $W = 10, T = 15$ bu zor senaryoda her veri setinde 4 yanlış alarm üretmiş ve 2 saldırıyı kaçırmıştır. Eşikler, sistemin normal trafiğine göre ayarlanmalıdır.
5. **Sınırlılıklar:**
   - Tespit yalnızca istek yoğunluğuna dayanır; uygulama saldırı türünü sınıflandırmaz. "Brute-Force Login" gibi etiketler sentetik veri üretecinden gelir.
   - Birçok IP'ye dağıtılmış (DDoS) veya eşiğin altında kalacak kadar yavaş saldırılar tespit edilemez.
   - Deneyler sentetik veriyle yapılmıştır; önem ve süre katsayıları da varsayımdır. Gerçek loglarda sonuçlar farklı olabilir.
6. **Ölçeklenebilirlik:** $N = 100.000$ kayıtta sıralama `12,0 ms`, ardından tüm IP'lerin taranması `12,7 ms` sürmüştür. Uygulama kayıtları toplu olarak bellekte işler; sürekli akan log verisi için ek geliştirme gerekir.

---

## 7. Modüler Kod Mimarisi ve Sunum Özeti

```text
siber_guvenlik_log_analizi/
├── include/
│   ├── log_types.h      # LogRecord, LogDataset, RangeQueryResult, SuspiciousPeriod
│   ├── algorithms.h     # Merge Sort, Linear Search, Binary Search, Sliding Window
│   ├── triage.h         # Olay önceliklendirme: Knapsack DP, Greedy, kaba kuvvet
│   ├── log_io.h         # CSV okuma/yazma ve deterministik sentetik log üretici
│   ├── metrics.h        # Yüksek çözünürlüklü zamanlayıcı ve dinamik bellek izleyici
│   ├── benchmark.h      # 100..100.000 kayıt performans ve çoklu sorgu deney modülü
│   └── tests.h          # Otomatik birim ve doğruluk test paketi
├── src/
│   ├── main.c           # Etkileşimli Türkçe menü + komut satırı arayüzü (CLI)
│   ├── log_types.c      # IPv4 & taşınabilir UTC ISO-8601 dönüştürücüler
│   ├── algorithms.c     # Sıralama, arama ve Sliding Window implementasyonu
│   ├── triage.c         # Knapsack DP + Greedy + kaba kuvvet implementasyonu
│   ├── log_io.c         # CSV I/O ve saldırı enjeksiyonlu veri üretici
│   ├── metrics.c        # QueryPerformanceCounter ve exact heap byte tracker
│   ├── benchmark.c      # Deney çalıştırıcı ve CSV raporlayıcı
│   └── tests.c          # 6 test grubu (kararlılık, eşdeğerlik, kaba kuvvet, knapsack, sızıntı)
├── data/
│   └── sample_access.csv        # 10.000 kayıttan oluşan örnek web sunucusu log dosyası
├── results/
│   ├── benchmark_results.csv    # Ana deney sonuç tablosu
│   ├── query_scaling.csv        # N=50.000 sorgu ölçeklenme tablosu
│   ├── window_scaling.csv       # Sliding Window'un m'ye göre ölçeklenmesi
│   ├── knapsack_results.csv     # DP, Greedy ve kaba kuvvet karşılaştırması
│   └── detection_quality.csv    # Pencere/eşik değerlerine göre tespit kalitesi
├── CMakeLists.txt       # CLion / CMake derleme yapılandırması
├── Makefile             # GNU Make derleme dosyası
├── build.bat            # Windows tek tıkla derleme betiği
├── README.md            # Derleme ve kullanım kılavuzu
└── RAPOR.md             # Bu dönem projesi raporu
```
