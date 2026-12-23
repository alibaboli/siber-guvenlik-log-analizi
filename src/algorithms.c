#include "algorithms.h"
#include "metrics.h"

#include <string.h>

/* =========================================================================
 * 1. MERGE SORT (Bol ve Yonet / Siralama)
 *    - Sifirdan kodlanmistir (qsort kullanilmaz).
 *    - Tek seferde tahsis edilen O(n) yardimci tampon (tmp) ile calisir.
 *    - Kararlidir (stable): esit anahtarlarda sol yaridaki kayit once alinir.
 *    - Zaman Karmasikligi: En iyi / Ortalama / En kotu = Theta(n log n)
 *    - Bellek Karmasikligi: O(n) yardimci dizi + O(log n) ozyineleme yigini
 * ========================================================================= */

static void merge_by_time(LogRecord *arr, LogRecord *tmp,
                          size_t left, size_t mid, size_t right,
                          size_t *comparisons) {
    size_t i = left;
    size_t j = mid + 1;
    size_t k = left;
    size_t cmp = 0;

    while (i <= mid && j <= right) {
        cmp++;
        /* <= kosulu kararliligi (stability) garanti eder */
        if (arr[i].timestamp <= arr[j].timestamp) {
            tmp[k++] = arr[i++];
        } else {
            tmp[k++] = arr[j++];
        }
    }

    while (i <= mid) {
        tmp[k++] = arr[i++];
    }
    while (j <= right) {
        tmp[k++] = arr[j++];
    }

    memcpy(arr + left, tmp + left, (right - left + 1) * sizeof(LogRecord));
    *comparisons += cmp;
}

static void merge_sort_time_rec(LogRecord *arr, LogRecord *tmp,
                                size_t left, size_t right,
                                size_t *comparisons) {
    if (left >= right) return;
    size_t mid = left + (right - left) / 2;
    merge_sort_time_rec(arr, tmp, left, mid, comparisons);
    merge_sort_time_rec(arr, tmp, mid + 1, right, comparisons);
    merge_by_time(arr, tmp, left, mid, right, comparisons);
}

bool merge_sort_by_time(LogRecord *records, size_t count, SortStats *stats) {
    SortStats local_stats = {0.0, 0, 0};
    double t0 = timer_now_ms();

    if (count > 1) {
        size_t aux_bytes = count * sizeof(LogRecord);
        LogRecord *tmp = (LogRecord *)tracked_malloc(aux_bytes);
        if (!tmp) return false;
        local_stats.aux_memory_bytes = aux_bytes;

        merge_sort_time_rec(records, tmp, 0, count - 1, &local_stats.comparisons);
        tracked_free(tmp);
    }

    local_stats.elapsed_ms = timer_now_ms() - t0;
    if (stats) *stats = local_stats;
    return true;
}

/* --- Merge Sort (ip_addr, timestamp) sirasi (Tum IP tarama modu icin) --- */

static void merge_by_ip_time(LogRecord *arr, LogRecord *tmp,
                             size_t left, size_t mid, size_t right,
                             size_t *comparisons) {
    size_t i = left;
    size_t j = mid + 1;
    size_t k = left;
    size_t cmp = 0;

    while (i <= mid && j <= right) {
        cmp++;
        bool take_left = (arr[i].ip_addr < arr[j].ip_addr) ||
                         (arr[i].ip_addr == arr[j].ip_addr &&
                          arr[i].timestamp <= arr[j].timestamp);
        if (take_left) {
            tmp[k++] = arr[i++];
        } else {
            tmp[k++] = arr[j++];
        }
    }

    while (i <= mid)   tmp[k++] = arr[i++];
    while (j <= right) tmp[k++] = arr[j++];

    memcpy(arr + left, tmp + left, (right - left + 1) * sizeof(LogRecord));
    *comparisons += cmp;
}

static void merge_sort_ip_time_rec(LogRecord *arr, LogRecord *tmp,
                                   size_t left, size_t right,
                                   size_t *comparisons) {
    if (left >= right) return;
    size_t mid = left + (right - left) / 2;
    merge_sort_ip_time_rec(arr, tmp, left, mid, comparisons);
    merge_sort_ip_time_rec(arr, tmp, mid + 1, right, comparisons);
    merge_by_ip_time(arr, tmp, left, mid, right, comparisons);
}

bool merge_sort_by_ip_time(LogRecord *records, size_t count, SortStats *stats) {
    SortStats local_stats = {0.0, 0, 0};
    double t0 = timer_now_ms();

    if (count > 1) {
        size_t aux_bytes = count * sizeof(LogRecord);
        LogRecord *tmp = (LogRecord *)tracked_malloc(aux_bytes);
        if (!tmp) return false;
        local_stats.aux_memory_bytes = aux_bytes;

        merge_sort_ip_time_rec(records, tmp, 0, count - 1, &local_stats.comparisons);
        tracked_free(tmp);
    }

    local_stats.elapsed_ms = timer_now_ms() - t0;
    if (stats) *stats = local_stats;
    return true;
}

/* =========================================================================
 * 2. LINEAR SEARCH (Dogrusal Arama)
 *    - Tum kayitlari bastan sona tek geciste tarar (siralama gerektirmez).
 *    - Zaman Karmasikligi: Theta(n)
 *    - Ek Bellek Karmasikligi: O(1) (cikti dizisi haric)
 * ========================================================================= */

bool linear_search_range(const LogRecord *records, size_t count,
                         int64_t start_time, int64_t end_time,
                         bool filter_ip, uint32_t target_ip,
                         bool collect_records,
                         RangeQueryResult *out) {
    if (!out) return false;
    out->matches     = NULL;
    out->match_count = 0;
    out->comparisons = 0;
    out->elapsed_ms  = 0.0;

    double t0 = timer_now_ms();

    if (!records || count == 0 || start_time > end_time) {
        out->elapsed_ms = timer_now_ms() - t0;
        return true;
    }

    size_t cmp = 0;
    size_t found = 0;

    if (!collect_records) {
        for (size_t i = 0; i < count; i++) {
            cmp++;
            int64_t ts = records[i].timestamp;
            if (ts >= start_time && ts <= end_time) {
                if (!filter_ip || records[i].ip_addr == target_ip) {
                    found++;
                }
            }
        }
    } else {
        /* 1. gecis: kesin boyutu hesapla veya dinamik dizi buyut (tek gecis + amortize O(1) push) */
        size_t cap = 64;
        LogRecord *buf = (LogRecord *)tracked_malloc(cap * sizeof(LogRecord));
        if (!buf) return false;

        for (size_t i = 0; i < count; i++) {
            cmp++;
            int64_t ts = records[i].timestamp;
            if (ts >= start_time && ts <= end_time) {
                if (!filter_ip || records[i].ip_addr == target_ip) {
                    if (found == cap) {
                        cap *= 2;
                        LogRecord *nb = (LogRecord *)tracked_realloc(buf, cap * sizeof(LogRecord));
                        if (!nb) {
                            tracked_free(buf);
                            return false;
                        }
                        buf = nb;
                    }
                    buf[found++] = records[i];
                }
            }
        }
        if (found == 0) {
            tracked_free(buf);
            buf = NULL;
        }
        out->matches = buf;
    }

    out->match_count = found;
    out->comparisons = cmp;
    out->elapsed_ms  = timer_now_ms() - t0;
    return true;
}

/* =========================================================================
 * 3. BINARY SEARCH (Ikili Arama - Bol ve Yonet)
 *    - Zaman damgasina gore sirali dizide lower_bound ve upper_bound bulur.
 *    - Sifirdan kodlanmistir (bsearch kullanilmaz).
 *    - Zaman Karmasikligi: O(log n) sinir bulma + O(k) aralik tarama = O(log n + k)
 *    - Ek Bellek Karmasikligi: O(1) (cikti dizisi haric)
 * ========================================================================= */

size_t binary_search_lower_bound(const LogRecord *records, size_t count,
                                 int64_t target_time, size_t *comparisons) {
    size_t low = 0;
    size_t high = count;
    size_t cmp = 0;

    while (low < high) {
        size_t mid = low + (high - low) / 2;
        cmp++;
        if (records[mid].timestamp < target_time) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (comparisons) *comparisons += cmp;
    return low;
}

size_t binary_search_upper_bound(const LogRecord *records, size_t count,
                                 int64_t target_time, size_t *comparisons) {
    size_t low = 0;
    size_t high = count;
    size_t cmp = 0;

    while (low < high) {
        size_t mid = low + (high - low) / 2;
        cmp++;
        if (records[mid].timestamp <= target_time) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (comparisons) *comparisons += cmp;
    return low;
}

bool binary_search_range(const LogRecord *records, size_t count,
                         int64_t start_time, int64_t end_time,
                         bool filter_ip, uint32_t target_ip,
                         bool collect_records,
                         RangeQueryResult *out) {
    if (!out) return false;
    out->matches     = NULL;
    out->match_count = 0;
    out->comparisons = 0;
    out->elapsed_ms  = 0.0;

    double t0 = timer_now_ms();

    if (!records || count == 0 || start_time > end_time) {
        out->elapsed_ms = timer_now_ms() - t0;
        return true;
    }

    size_t cmp = 0;
    size_t lb = binary_search_lower_bound(records, count, start_time, &cmp);
    size_t ub = binary_search_upper_bound(records, count, end_time, &cmp);

    if (lb >= ub) {
        out->comparisons = cmp;
        out->elapsed_ms  = timer_now_ms() - t0;
        return true;
    }

    size_t range_len = ub - lb;

    /* Saf zaman araligi sayimi: O(log n) zamanda biter! */
    if (!filter_ip && !collect_records) {
        out->match_count = range_len;
        out->comparisons = cmp;
        out->elapsed_ms  = timer_now_ms() - t0;
        return true;
    }

    if (!filter_ip && collect_records) {
        LogRecord *buf = (LogRecord *)tracked_malloc(range_len * sizeof(LogRecord));
        if (!buf) return false;
        memcpy(buf, records + lb, range_len * sizeof(LogRecord));
        out->matches     = buf;
        out->match_count = range_len;
        out->comparisons = cmp;
        out->elapsed_ms  = timer_now_ms() - t0;
        return true;
    }

    /* IP filtresi aktif: sadece [lb, ub) icindeki k kaydi tara */
    size_t found = 0;
    if (!collect_records) {
        for (size_t i = lb; i < ub; i++) {
            cmp++;
            if (records[i].ip_addr == target_ip) {
                found++;
            }
        }
    } else {
        LogRecord *buf = (LogRecord *)tracked_malloc(range_len * sizeof(LogRecord));
        if (!buf) return false;
        for (size_t i = lb; i < ub; i++) {
            cmp++;
            if (records[i].ip_addr == target_ip) {
                buf[found++] = records[i];
            }
        }
        if (found == 0) {
            tracked_free(buf);
            buf = NULL;
        }
        out->matches = buf;
    }

    out->match_count = found;
    out->comparisons = cmp;
    out->elapsed_ms  = timer_now_ms() - t0;
    return true;
}

/* =========================================================================
 * 4. SLIDING WINDOW (Kayan Pencere / Two Pointers)
 *    - Zaman sirali, tek IP'ye ait kayitlarda [t, t + window_sec] suresi
 *      icindeki istek sayisini O(m) zamanda takip eder.
 *    - Esigi (>= threshold) asan cakisan pencereleri tek bir supheli donem
 *      (SuspiciousPeriod) altinda birlestirir ve zirve pencereyi kaydeder.
 *    - Zaman Karmasikligi: O(m)  (left ve right her biri en fazla m kez artar)
 *    - Ek Bellek Karmasikligi: O(1) (cikti listesi haric)
 * ========================================================================= */

/* Donemi kapatir: toplam ve reddedilen istekleri sayip listeye ekler.
 * Donemler ortak kayit icermedigi icin tum cagrilarin toplam maliyeti O(m)'dir. */
static bool close_period(const LogRecord *records, size_t first, size_t last,
                         SuspiciousPeriod *period, SuspiciousList *out) {
    period->total_requests_in_period = last - first + 1;
    period->denied_requests = 0;
    for (size_t i = first; i <= last; i++) {
        uint16_t code = records[i].status_code;
        if (code == 401 || code == 403 || code == 429) period->denied_requests++;
    }
    return suspicious_list_push(out, period);
}

static bool sliding_window_append_ip(const LogRecord *ip_sorted_records, size_t count,
                                     uint32_t target_ip,
                                     int64_t window_sec, size_t threshold,
                                     SuspiciousList *out) {
    if (count == 0 || threshold == 0 || window_sec < 0) return true;

    size_t left = 0;
    bool in_period = false;
    SuspiciousPeriod cur;
    memset(&cur, 0, sizeof(cur));
    size_t period_first_idx = 0;
    size_t period_last_idx  = 0;

    for (size_t right = 0; right < count; right++) {
        while (ip_sorted_records[right].timestamp - ip_sorted_records[left].timestamp > window_sec) {
            left++;
        }

        size_t win_count = right - left + 1;
        if (win_count >= threshold) {
            if (!in_period) {
                in_period = true;
                cur.ip_addr              = target_ip;
                cur.period_start         = ip_sorted_records[left].timestamp;
                cur.period_end           = ip_sorted_records[right].timestamp;
                cur.peak_window_start    = ip_sorted_records[left].timestamp;
                cur.peak_window_end      = ip_sorted_records[right].timestamp;
                cur.peak_window_requests = win_count;
                cur.trigger_window_count = 1;
                period_first_idx         = left;
                period_last_idx          = right;
            } else if (left <= period_last_idx) {
                /* Onceki supheli pencere ile ortak kayit paylasiyor -> ayni donem */
                cur.period_end = ip_sorted_records[right].timestamp;
                period_last_idx = right;
                cur.trigger_window_count++;
                if (win_count > cur.peak_window_requests) {
                    cur.peak_window_requests = win_count;
                    cur.peak_window_start    = ip_sorted_records[left].timestamp;
                    cur.peak_window_end      = ip_sorted_records[right].timestamp;
                }
            } else {
                /* Tamamen ayrik yeni supheli donem */
                if (!close_period(ip_sorted_records, period_first_idx, period_last_idx,
                                  &cur, out)) return false;

                cur.ip_addr              = target_ip;
                cur.period_start         = ip_sorted_records[left].timestamp;
                cur.period_end           = ip_sorted_records[right].timestamp;
                cur.peak_window_start    = ip_sorted_records[left].timestamp;
                cur.peak_window_end      = ip_sorted_records[right].timestamp;
                cur.peak_window_requests = win_count;
                cur.trigger_window_count = 1;
                period_first_idx         = left;
                period_last_idx          = right;
            }
        }
    }

    if (in_period) {
        if (!close_period(ip_sorted_records, period_first_idx, period_last_idx,
                          &cur, out)) return false;
    }

    return true;
}

bool sliding_window_detect(const LogRecord *ip_sorted_records, size_t count,
                           uint32_t target_ip,
                           int64_t window_sec, size_t threshold,
                           SuspiciousList *out) {
    if (!out) return false;
    suspicious_list_init(out);

    double t0 = timer_now_ms();
    bool ok = sliding_window_append_ip(ip_sorted_records, count, target_ip,
                                       window_sec, threshold, out);
    out->elapsed_ms = timer_now_ms() - t0;
    return ok;
}

bool sliding_window_detect_all_ips(const LogRecord *time_sorted_records, size_t count,
                                   int64_t start_time, int64_t end_time,
                                   int64_t window_sec, size_t threshold,
                                   SuspiciousList *out) {
    if (!out) return false;
    suspicious_list_init(out);

    double t0 = timer_now_ms();

    /* 1. Binary Search ile [start_time, end_time] dilimini al: O(log n + k) */
    RangeQueryResult slice;
    if (!binary_search_range(time_sorted_records, count, start_time, end_time,
                             false, 0, true, &slice)) {
        return false;
    }

    if (slice.match_count == 0) {
        range_result_free(&slice);
        out->elapsed_ms = timer_now_ms() - t0;
        return true;
    }

    /* 2. Kendi Merge Sort algoritmamizla (ip, timestamp) sirasina diz: O(k log k) */
    if (!merge_sort_by_ip_time(slice.matches, slice.match_count, NULL)) {
        range_result_free(&slice);
        return false;
    }

    /* 3. Her IP blogu icin Sliding Window uygula: toplam O(k) */
    size_t idx = 0;
    while (idx < slice.match_count) {
        uint32_t ip = slice.matches[idx].ip_addr;
        size_t group_start = idx;
        while (idx < slice.match_count && slice.matches[idx].ip_addr == ip) {
            idx++;
        }
        size_t group_len = idx - group_start;
        if (group_len >= threshold) {
            if (!sliding_window_append_ip(slice.matches + group_start, group_len,
                                          ip, window_sec, threshold, out)) {
                range_result_free(&slice);
                suspicious_list_free(out);
                return false;
            }
        }
    }

    range_result_free(&slice);
    out->elapsed_ms = timer_now_ms() - t0;
    return true;
}

/* =========================================================================
 * 5. REFERANS KABA KUVVET (Brute-Force) PENCERE DOGRULAMASI - O(m^2)
 * ========================================================================= */

size_t bruteforce_window_max_count(const LogRecord *ip_sorted_records, size_t count,
                                   int64_t window_sec, size_t *trigger_count,
                                   size_t threshold) {
    size_t max_cnt = 0;
    size_t triggers = 0;
    for (size_t right = 0; right < count; right++) {
        size_t cnt = 0;
        for (size_t left = 0; left <= right; left++) {
            if (ip_sorted_records[right].timestamp - ip_sorted_records[left].timestamp <= window_sec) {
                cnt = right - left + 1;
                break;
            }
        }
        if (cnt > max_cnt) max_cnt = cnt;
        if (cnt >= threshold) triggers++;
    }
    if (trigger_count) *trigger_count = triggers;
    return max_cnt;
}

/* =========================================================================
 * DOGRULUK YARDIMCILARI
 * ========================================================================= */

bool is_sorted_by_time(const LogRecord *records, size_t count) {
    for (size_t i = 1; i < count; i++) {
        if (records[i - 1].timestamp > records[i].timestamp) {
            return false;
        }
    }
    return true;
}

bool verify_range_results_equal(const RangeQueryResult *a, const RangeQueryResult *b) {
    if (!a || !b) return false;
    if (a->match_count != b->match_count) return false;
    if (a->matches == NULL || b->matches == NULL) return true;

    for (size_t i = 0; i < a->match_count; i++) {
        if (a->matches[i].timestamp   != b->matches[i].timestamp ||
            a->matches[i].ip_addr     != b->matches[i].ip_addr ||
            a->matches[i].orig_index  != b->matches[i].orig_index ||
            a->matches[i].status_code != b->matches[i].status_code) {
            return false;
        }
    }
    return true;
}
