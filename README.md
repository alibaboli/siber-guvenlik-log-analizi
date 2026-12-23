# BMT317 – Siber Güvenlik Log Analizi ve Şüpheli Yoğunluk Takibi (C)

Gazi Üniversitesi Teknoloji Fakültesi Bilgisayar Mühendisliği Bölümü **2026–2027 BMT317 Algoritmalar Dönem Projesi** kapsamında ISO C11 dili ile sıfırdan geliştirilmiş web sunucusu erişim logu analiz uygulaması.

## Özellikler ve Algoritmalar
- **Merge Sort (`src/algorithms.c`):** Log kayıtlarını zaman damgasına göre kararlı (stable) sıralar ($\Theta(n \log n)$ zaman, $O(n)$ ek bellek).
- **Linear Search (`src/algorithms.c`):** Sırasız veya sıralı dizide zaman aralığı (ve isteğe bağlı IP) sorgusu yapar ($\Theta(n)$).
- **Binary Search (`src/algorithms.c`):** Sıralı dizide `lower_bound` ve `upper_bound` ile aralık bulur ($O(\log n + k)$). Aynı sorgu için Linear Search ile sonuç doğruluğu ve çalışma süresi karşılaştırılır.
- **Sliding Window (`src/algorithms.c`):** $W$ saniyelik kayan pencerede istek sayısı eşik değeri $T$'ye ulaşan veya aşan şüpheli dönemleri $O(m)$ zamanda tespit eder ve çakışan pencereleri tek olay altında birleştirir.
- **0/1 Knapsack – Dinamik Programlama (`src/triage.c`):** Analistin sınırlı süresinde toplam önemi en yüksek olay kümesini $O(p \cdot B)$ zamanda optimal olarak seçer; sonuç Greedy yaklaşımla karşılaştırılır.
- **Performans & Doğruluk Paketi:** `100`, `1.000`, `5.000`, `10.000`, `50.000`, `100.000` kayıt üzerinde tek/çoklu sorgu karşılaştırması, başabaş noktası ($Q^*$), bellek takibi ve CSV dışa aktarımı.

## Derleme

### 1. Windows (`build.bat` ile tek komut)
```bat
build.bat
```

### 2. CLion / CMake ile
Klasörü doğrudan **CLion** içinde açın (`CMakeLists.txt` otomatik tanınır) ve `log_analyzer` hedefini çalıştırın.

### 3. GCC / Make ile
```bash
gcc -std=c11 -O2 -Wall -Wextra -Wpedantic -Iinclude src/*.c -o log_analyzer.exe -lpsapi -lm
```
*(Linux/macOS ortamında `-lpsapi` parametresini kaldırıp `-lm` ile derleyin.)*

## Kullanım

### Etkileşimli Menü (Sunum / Demo İçin)
```bat
log_analyzer.exe
```

### Komut Satırı Modları
```bat
:: 1. Tüm birim ve doğruluk testlerini çalıştır (6/6 test + bellek sızıntısı kontrolü)
log_analyzer.exe --test

:: 2. Kapsamlı performans karşılaştırmasını çalıştır ve CSV tabloları üret
log_analyzer.exe --benchmark results/benchmark_results.csv results/query_scaling.csv results/window_scaling.csv results/knapsack_results.csv results/detection_quality.csv

:: 3. Sentetik log dosyası üret (10.000 kayıt, 4 enjekte saldırı dönemi)
log_analyzer.exe --generate 10000 data/sample_access.csv

:: 4. Belirli bir IP adresini analiz et (Linear vs Binary + Sliding Window)
log_analyzer.exe --analyze data/sample_access.csv 192.168.1.45 "2026-12-21 08:14:00" "2026-12-21 08:16:00" 10 15

:: 5. Zaman aralığındaki TÜM IP adreslerini tara ve olayları 30 dakikalık bütçeyle önceliklendir
log_analyzer.exe --analyze data/sample_access.csv ALL "2026-12-21 08:00:00" "2026-12-21 10:00:00" 10 15 30
```

## Proje Raporu
Tüm teorik karmaşıklık analizleri, test sonuçları ve deneysel performans tabloları [RAPOR.md](RAPOR.md) dosyasında yer almaktadır.
