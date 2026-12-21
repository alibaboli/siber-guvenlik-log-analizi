#ifndef ALGORITHMS_H
#define ALGORITHMS_H

#include "log_types.h"
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/*
 * Tum algoritmalarin temel mantigi sifirdan C dili ile kodlanmistir.
 * qsort() veya bsearch() gibi hazir kutuphane fonksiyonlari kullanilmaz.
 */

/* Siralama istatistikleri */
typedef struct {
    double elapsed_ms;
    size_t comparisons;
    size_t aux_memory_bytes;
} SortStats;

/*
 * 1. MERGE SORT (Bol ve Yonet / Siralama)
 * Kayitlari zaman damgasina gore artan sirada kararli (stable) olarak siralar.
 * Zaman: Theta(n log n), Ek Bellek: O(n)
 */
bool merge_sort_by_time(LogRecord *records, size_t count, SortStats *stats);

/*
 * 1b. MERGE SORT - IP + Zaman (Tum IP'leri tarama modu icin)
 * Kayitlari once ip_addr, esitse timestamp artan sirasina gore kararli siralar.
 * Zaman: Theta(n log n), Ek Bellek: O(n)
 */
bool merge_sort_by_ip_time(LogRecord *records, size_t count, SortStats *stats);

/*
 * 2. LINEAR SEARCH (Dogrusal Arama)
 * Sirali veya sirasiz dizide [start_time, end_time] araligindaki (ve istege bagli
 * filter_ip == true ise target_ip ile eslesen) kayitlari bulur.
 * collect_records == false ise yalnizca sayim yapar (bellek tahsisi yapmadan).
 * Zaman: Theta(n), Ek Bellek: O(1) (cikti dizisi haric)
 */
bool linear_search_range(const LogRecord *records, size_t count,
                         int64_t start_time, int64_t end_time,
                         bool filter_ip, uint32_t target_ip,
                         bool collect_records,
                         RangeQueryResult *out);

/*
 * 3. BINARY SEARCH (Ikili Arama - Bol ve Yonet)
 * Zaman damgasina gore SIRALI dizide alt ve ust sinir indekslerini bulur.
 * lower_bound: timestamp >= target olan ilk indeks
 * upper_bound: timestamp >  target olan ilk indeks
 * Zaman: O(log n)
 */
size_t binary_search_lower_bound(const LogRecord *records, size_t count,
                                 int64_t target_time, size_t *comparisons);
size_t binary_search_upper_bound(const LogRecord *records, size_t count,
                                 int64_t target_time, size_t *comparisons);

/*
 * Binary Search tabanli zaman araligi sorgusu.
 * [start_time, end_time] araligini O(log n) ile bulur, aralik icindeki k kaydi
 * tarayarak (istege bagli IP filtresi ile) dondurur.
 * Zaman: O(log n + k), Ek Bellek: O(1) (cikti dizisi haric)
 */
bool binary_search_range(const LogRecord *records, size_t count,
                         int64_t start_time, int64_t end_time,
                         bool filter_ip, uint32_t target_ip,
                         bool collect_records,
                         RangeQueryResult *out);

/*
 * 4. SLIDING WINDOW (Kayan Pencere / Two Pointers)
 * Tek bir IP adresine ait zaman sirali kayit dizisinde, window_sec saniyelik
 * herhangi bir [t, t + window_sec] penceresinde en az `threshold` adet istek
 * iceren supheli donemleri tespit eder. Cakisan pencereleri birlestirir.
 * Zaman: O(m), Ek Bellek: O(1) (cikti listesi haric)
 */
bool sliding_window_detect(const LogRecord *ip_sorted_records, size_t count,
                           uint32_t target_ip,
                           int64_t window_sec, size_t threshold,
                           SuspiciousList *out);

/*
 * 4b. TUM IP'LER ICIN SLIDING WINDOW TARAMASI
 * Verilen zaman araligindaki tum kayitlari kopyalar, custom merge_sort_by_ip_time
 * ile (ip, timestamp) sirasina dizer ve her IP grubu icin Sliding Window calistirir.
 * Zaman: O(k log k)
 */
bool sliding_window_detect_all_ips(const LogRecord *time_sorted_records, size_t count,
                                   int64_t start_time, int64_t end_time,
                                   int64_t window_sec, size_t threshold,
                                   SuspiciousList *out);

/*
 * 5. DOGRULAMA ICIN REFERANS KABA KUVVET (Brute-Force) PENCERE KONTROLU
 * O(m^2) yaklasimla bir IP'nin en yogun pencere istek sayisini ve esigi asan
 * pencere olup olmadigini hesaplar. Sliding Window dogruluk testi icin kullanilir.
 */
size_t bruteforce_window_max_count(const LogRecord *ip_sorted_records, size_t count,
                                   int64_t window_sec, size_t *trigger_count,
                                   size_t threshold);

/* Dogruluk yardimcilari */
bool is_sorted_by_time(const LogRecord *records, size_t count);
bool verify_range_results_equal(const RangeQueryResult *a, const RangeQueryResult *b);

#endif /* ALGORITHMS_H */
