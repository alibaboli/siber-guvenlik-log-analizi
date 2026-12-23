#include "triage.h"
#include "metrics.h"

#include <string.h>

TriageItem triage_item_from_period(const SuspiciousPeriod *period) {
    TriageItem item;
    item.cost = 5 + (period->total_requests_in_period + 4) / 5;
    item.severity = (uint64_t)period->peak_window_requests +
                    2u * (uint64_t)period->denied_requests;
    return item;
}

static bool result_init(TriageResult *out, size_t count) {
    memset(out, 0, sizeof(*out));
    out->selected = (bool *)tracked_calloc(count, sizeof(bool));
    return out->selected != NULL;
}

static void result_select(TriageResult *out, const TriageItem *items, size_t i) {
    out->selected[i] = true;
    out->selected_count++;
    out->total_cost     += items[i].cost;
    out->total_severity += items[i].severity;
}

void triage_result_free(TriageResult *res) {
    if (!res) return;
    tracked_free(res->selected);
    memset(res, 0, sizeof(*res));
}

/* =========================================================================
 * 1. DINAMIK PROGRAMLAMA (0/1 Knapsack, tabulation)
 *
 *    dp[i][b] = ilk i olay ve b dakika ile ulasilabilen en yuksek onem puani
 *
 *    dp[0][b] = 0
 *    dp[i][b] = dp[i-1][b]                                  (olay sigmiyor)
 *    dp[i][b] = max(dp[i-1][b], onem_i + dp[i-1][b - sure_i])
 *
 *    - Zaman: O(p * B), Bellek: O(p * B)
 * ========================================================================= */

bool triage_dynamic_programming(const TriageItem *items, size_t count,
                                size_t budget, TriageResult *out) {
    if (!out || (!items && count > 0)) return false;
    double t0 = timer_now_ms();

    /* Butce toplam maliyetten buyukse fazlasi ise yaramaz: tabloyu kucult */
    size_t cost_sum = 0;
    for (size_t i = 0; i < count && cost_sum < budget; i++) {
        size_t room = budget - cost_sum;
        cost_sum += (items[i].cost < room) ? items[i].cost : room;
    }
    if (cost_sum < budget) budget = cost_sum;

    /* Tablo boyutu size_t sinirini asmamali */
    if (budget == SIZE_MAX || count == SIZE_MAX) return false;
    size_t width = budget + 1;
    if (width > SIZE_MAX / sizeof(uint64_t) / (count + 1)) return false;
    size_t table_bytes = (count + 1) * width * sizeof(uint64_t);

    if (!result_init(out, count)) return false;
    uint64_t *dp = (uint64_t *)tracked_malloc(table_bytes);
    if (!dp) {
        triage_result_free(out);
        return false;
    }

    /* Taban durum: hic olay yokken puan 0'dir */
    for (size_t b = 0; b < width; b++) dp[b] = 0;

    /* Tabloyu doldur: her satir yalnizca bir onceki satira baglidir */
    for (size_t i = 1; i <= count; i++) {
        const uint64_t *prev = dp + (i - 1) * width;
        uint64_t       *cur  = dp + i * width;
        size_t   cost     = items[i - 1].cost;
        uint64_t severity = items[i - 1].severity;

        for (size_t b = 0; b < width; b++) {
            cur[b] = prev[b];
            if (cost <= b && severity + prev[b - cost] > cur[b]) {
                cur[b] = severity + prev[b - cost];
            }
        }
    }

    /* Geri izleme: deger degistiyse i. olay secilmis demektir */
    size_t b = budget;
    for (size_t i = count; i > 0; i--) {
        if (dp[i * width + b] != dp[(i - 1) * width + b]) {
            result_select(out, items, i - 1);
            b -= items[i - 1].cost;
        }
    }

    tracked_free(dp);
    out->aux_memory_bytes = table_bytes;
    out->elapsed_ms = timer_now_ms() - t0;
    return true;
}

/* =========================================================================
 * 2. ACGOZLU (Greedy) - onem/maliyet orani en yuksek olan once
 *    - Siralama icin indeksler uzerinde kararli Merge Sort kullanilir.
 *    - Kesirli knapsack'te optimaldir, 0/1 knapsack'te optimal olmayabilir.
 * ========================================================================= */

/* a/b >= c/d karsilastirmasi bolme yerine capraz carpimla yapilir */
static bool ratio_not_less(const TriageItem *x, const TriageItem *y) {
    return x->severity * (uint64_t)y->cost >= y->severity * (uint64_t)x->cost;
}

static void sort_by_ratio(const TriageItem *items, size_t *idx, size_t *tmp,
                          size_t left, size_t right) {
    if (left >= right) return;
    size_t mid = left + (right - left) / 2;
    sort_by_ratio(items, idx, tmp, left, mid);
    sort_by_ratio(items, idx, tmp, mid + 1, right);

    size_t i = left, j = mid + 1, k = left;
    while (i <= mid && j <= right) {
        if (ratio_not_less(&items[idx[i]], &items[idx[j]])) tmp[k++] = idx[i++];
        else                                                tmp[k++] = idx[j++];
    }
    while (i <= mid)   tmp[k++] = idx[i++];
    while (j <= right) tmp[k++] = idx[j++];
    memcpy(idx + left, tmp + left, (right - left + 1) * sizeof(size_t));
}

bool triage_greedy(const TriageItem *items, size_t count,
                   size_t budget, TriageResult *out) {
    if (!out || (!items && count > 0)) return false;
    double t0 = timer_now_ms();

    if (count > SIZE_MAX / (2 * sizeof(size_t))) return false;
    if (!result_init(out, count)) return false;

    size_t aux_bytes = 2 * count * sizeof(size_t);
    size_t *idx = (size_t *)tracked_malloc(aux_bytes);
    if (!idx) {
        triage_result_free(out);
        return false;
    }
    for (size_t i = 0; i < count; i++) idx[i] = i;
    if (count > 1) sort_by_ratio(items, idx, idx + count, 0, count - 1);

    for (size_t k = 0; k < count; k++) {
        if (items[idx[k]].cost <= budget - out->total_cost) {
            result_select(out, items, idx[k]);
        }
    }

    tracked_free(idx);
    out->aux_memory_bytes = aux_bytes;
    out->elapsed_ms = timer_now_ms() - t0;
    return true;
}

/* =========================================================================
 * 3. KABA KUVVET - 2^p alt kumenin tamami (DP dogrulamasi icin referans)
 * ========================================================================= */

bool triage_bruteforce(const TriageItem *items, size_t count,
                       size_t budget, TriageResult *out) {
    if (!out || (!items && count > 0)) return false;
    if (count > TRIAGE_BRUTEFORCE_MAX_ITEMS) return false;
    double t0 = timer_now_ms();
    if (!result_init(out, count)) return false;

    uint32_t best_mask = 0;
    uint64_t best_severity = 0;
    for (uint32_t mask = 0; mask < (1u << count); mask++) {
        size_t cost = 0;
        uint64_t severity = 0;
        for (size_t i = 0; i < count; i++) {
            if (mask & (1u << i)) {
                cost     += items[i].cost;
                severity += items[i].severity;
            }
        }
        if (cost <= budget && severity > best_severity) {
            best_severity = severity;
            best_mask = mask;
        }
    }

    for (size_t i = 0; i < count; i++) {
        if (best_mask & (1u << i)) result_select(out, items, i);
    }
    out->elapsed_ms = timer_now_ms() - t0;
    return true;
}
