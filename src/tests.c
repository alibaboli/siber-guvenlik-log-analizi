#include "tests.h"
#include "algorithms.h"
#include "triage.h"
#include "log_io.h"
#include "metrics.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond, msg)                                              \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("  [BASARISIZ] %s (satir %d)\n", (msg), __LINE__);       \
            g_tests_failed++;                                               \
            return;                                                         \
        }                                                                   \
    } while (0)

static LogRecord make_rec(int64_t ts, const char *ip_str, uint32_t idx) {
    LogRecord r;
    memset(&r, 0, sizeof(r));
    r.timestamp = ts;
    parse_ipv4(ip_str, &r.ip_addr);
    r.orig_index = idx;
    r.status_code = 200;
    strcpy(r.method, "GET");
    strcpy(r.endpoint, "/");
    return r;
}

static void test_merge_sort_edge_and_stability(void) {
    /* 1. Bos ve tek elemanli dizi */
    SortStats st;
    ASSERT_TRUE(merge_sort_by_time(NULL, 0, &st), "Bos dizi siralama");
    LogRecord single = make_rec(1000, "10.0.0.1", 0);
    ASSERT_TRUE(merge_sort_by_time(&single, 1, &st), "Tek elemanli dizi siralama");
    ASSERT_TRUE(single.timestamp == 1000, "Tek eleman degeri korunmali");

    /* 2. Ters sirali dizi */
    LogRecord rev[10];
    for (int i = 0; i < 10; i++) {
        rev[i] = make_rec(2000 - i * 10, "10.0.0.2", (uint32_t)i);
    }
    ASSERT_TRUE(merge_sort_by_time(rev, 10, &st), "Ters sirali siralama");
    ASSERT_TRUE(is_sorted_by_time(rev, 10), "Ters sirali dizi artan sirada olmali");

    /* 3. Kararlilik (stability) testi: esit timestamp'larda orig_index korunmali */
    LogRecord dup[8] = {
        make_rec(500, "10.0.0.1", 0),
        make_rec(300, "10.0.0.2", 1),
        make_rec(500, "10.0.0.3", 2),
        make_rec(300, "10.0.0.4", 3),
        make_rec(500, "10.0.0.5", 4),
        make_rec(100, "10.0.0.6", 5),
        make_rec(300, "10.0.0.7", 6),
        make_rec(500, "10.0.0.8", 7)
    };
    ASSERT_TRUE(merge_sort_by_time(dup, 8, &st), "Esit anahtarli siralama");
    ASSERT_TRUE(is_sorted_by_time(dup, 8), "Esit anahtarli dizi sirali olmali");
    for (int i = 1; i < 8; i++) {
        if (dup[i - 1].timestamp == dup[i].timestamp) {
            ASSERT_TRUE(dup[i - 1].orig_index < dup[i].orig_index,
                        "Merge Sort kararli (stable) olmali");
        }
    }

    printf("  [GECTI] Merge Sort sinir durumlari ve kararlilik testi\n");
    g_tests_passed++;
}

static void test_search_equivalence(void) {
    LogRecord arr[10] = {
        make_rec(100, "192.168.1.1", 0),
        make_rec(100, "192.168.1.2", 1),
        make_rec(105, "192.168.1.1", 2),
        make_rec(110, "192.168.1.1", 3),
        make_rec(110, "192.168.1.3", 4),
        make_rec(110, "192.168.1.1", 5),
        make_rec(120, "192.168.1.2", 6),
        make_rec(150, "192.168.1.1", 7),
        make_rec(150, "192.168.1.1", 8),
        make_rec(200, "192.168.1.4", 9)
    };

    uint32_t ip1 = 0;
    parse_ipv4("192.168.1.1", &ip1);

    struct {
        int64_t s;
        int64_t e;
        bool    fip;
        size_t  expected;
    } cases[] = {
        { 50,  90,  false, 0  }, /* Sol dis sinir */
        { 210, 300, false, 0  }, /* Sag dis sinir */
        { 150, 100, false, 0  }, /* Ters aralik */
        { 100, 100, false, 2  }, /* Tek zaman damgasi (tekrarli) */
        { 110, 110, true,  2  }, /* Tek zaman damgasi + IP filtresi */
        { 100, 150, false, 9  }, /* Genis aralik */
        { 100, 150, true,  6  }, /* Genis aralik + IP filtresi */
        { 100, 200, false, 10 }  /* Tum dizi */
    };

    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        RangeQueryResult lr, br;
        ASSERT_TRUE(linear_search_range(arr, 10, cases[c].s, cases[c].e, cases[c].fip, ip1, true, &lr),
                    "Linear search calismali");
        ASSERT_TRUE(binary_search_range(arr, 10, cases[c].s, cases[c].e, cases[c].fip, ip1, true, &br),
                    "Binary search calismali");
        ASSERT_TRUE(lr.match_count == cases[c].expected, "Linear beklenen sayiyi bulmali");
        ASSERT_TRUE(br.match_count == cases[c].expected, "Binary beklenen sayiyi bulmali");
        ASSERT_TRUE(verify_range_results_equal(&lr, &br), "Linear ve Binary birebir ayni kayitlari dondurmeli");
        range_result_free(&lr);
        range_result_free(&br);
    }

    printf("  [GECTI] Linear Search vs Binary Search esdegerlik ve sinir durum testleri\n");
    g_tests_passed++;
}

static void test_sliding_window_cases_and_oracle(void) {
    uint32_t ip = 0;
    parse_ipv4("192.168.1.45", &ip);

    /* Senaryo: 2 ayrik saldiri donemi + arada normal istekler
     * Donem 1: t = 10, 12, 14, 16, 18 (W=10 icinde 5 istek -> esik 4'u asar)
     * Normal : t = 60, 90
     * Donem 2: t = 120, 121, 122, 123, 125, 130 (W=10 icinde 6 istek -> esik 4'u asar)
     */
    int64_t ts[] = { 10, 12, 14, 16, 18, 60, 90, 120, 121, 122, 123, 125, 130 };
    size_t m = sizeof(ts) / sizeof(ts[0]);
    LogRecord recs[13];
    for (size_t i = 0; i < m; i++) {
        recs[i] = make_rec(ts[i], "192.168.1.45", (uint32_t)i);
    }

    SuspiciousList list;
    ASSERT_TRUE(sliding_window_detect(recs, m, ip, 10, 4, &list), "Sliding window calismali");
    ASSERT_TRUE(list.count == 2, "Tam olarak 2 ayrik supheli donem bulunmali");
    ASSERT_TRUE(list.items[0].period_start == 10 && list.items[0].period_end == 18,
                "1. donem [10, 18] olmali");
    ASSERT_TRUE(list.items[0].peak_window_requests == 5, "1. donem zirve 5 olmali");
    ASSERT_TRUE(list.items[0].total_requests_in_period == 5, "1. donem toplam 5 olmali");

    ASSERT_TRUE(list.items[1].period_start == 120 && list.items[1].period_end == 130,
                "2. donem [120, 130] olmali");
    ASSERT_TRUE(list.items[1].peak_window_requests == 6, "2. donem zirve 6 olmali");
    ASSERT_TRUE(list.items[1].total_requests_in_period == 6, "2. donem toplam 6 olmali");

    /* O(m^2) brute-force oracle karsilastirmasi */
    size_t bf_triggers = 0;
    size_t bf_max = bruteforce_window_max_count(recs, m, 10, &bf_triggers, 4);
    size_t sw_max = 0;
    size_t sw_triggers = 0;
    for (size_t i = 0; i < list.count; i++) {
        if (list.items[i].peak_window_requests > sw_max) sw_max = list.items[i].peak_window_requests;
        sw_triggers += list.items[i].trigger_window_count;
    }
    ASSERT_TRUE(sw_max == bf_max, "Sliding Window zirvesi Brute-Force ile birebir esit olmali");
    ASSERT_TRUE(sw_triggers == bf_triggers, "Tetiklenen pencere sayisi Brute-Force ile esit olmali");
    suspicious_list_free(&list);

    /* Tam sinir testi: W = 10 iken [100, 111] araliginda 2 istek W'yi asar */
    LogRecord boundary[3] = {
        make_rec(100, "192.168.1.45", 0),
        make_rec(110, "192.168.1.45", 1),
        make_rec(111, "192.168.1.45", 2)
    };
    ASSERT_TRUE(sliding_window_detect(boundary, 3, ip, 10, 3, &list), "Sinir testi");
    ASSERT_TRUE(list.count == 0, "111 - 100 = 11 > 10 oldugu icin 3 istek esigi asilmamali");
    suspicious_list_free(&list);

    printf("  [GECTI] Sliding Window sinir durumlari ve O(m^2) Brute-Force dogrulamasi\n");
    g_tests_passed++;
}

static void test_synthetic_ground_truth_detection(void) {
    LogDataset ds;
    log_dataset_init(&ds);
    SyntheticMetadata meta;

    ASSERT_TRUE(log_generate_synthetic(&ds, 10000, 424242u, &meta), "10.000 sentetik log uretimi");
    ASSERT_TRUE(meta.burst_count == 4, "4 saldiri donemi enjekte edilmis olmali");

    SortStats st;
    ASSERT_TRUE(merge_sort_by_time(ds.records, ds.count, &st), "Merge Sort 10.000 kayit");
    ASSERT_TRUE(is_sorted_by_time(ds.records, ds.count), "10.000 kayit sirali olmali");

    SuspiciousList detected;
    ASSERT_TRUE(sliding_window_detect_all_ips(ds.records, ds.count,
                                              meta.min_timestamp, meta.max_timestamp,
                                              10, 15, &detected),
                "Tum IP taramasi");

    /* Enjekte edilen tum saldiri istekleri 401/403/429 yanitlidir */
    for (size_t d = 0; d < detected.count; d++) {
        ASSERT_TRUE(detected.items[d].denied_requests == detected.items[d].total_requests_in_period,
                    "Reddedilen istek sayisi dogru olmali");
    }

    /* Enjekte edilen her saldiri doneminin yakalandigini dogrula */
    for (size_t b = 0; b < meta.burst_count; b++) {
        bool found_burst = false;
        for (size_t d = 0; d < detected.count; d++) {
            if (detected.items[d].ip_addr == meta.bursts[b].attacker_ip &&
                detected.items[d].period_start <= meta.bursts[b].burst_end &&
                detected.items[d].period_end   >= meta.bursts[b].burst_start) {
                found_burst = true;
                break;
            }
        }
        ASSERT_TRUE(found_burst, "Enjekte edilen tum saldiri donemleri tespit edilmeli");
    }

    ASSERT_TRUE(detected.count == meta.burst_count,
                "Normal trafikte yanlis pozitif (false positive) olmamali");

    suspicious_list_free(&detected);
    log_dataset_free(&ds);

    printf("  [GECTI] Sentetik gercek-zemin (ground truth) saldiri tespiti (4/4 yakalandi, 0 FP)\n");
    g_tests_passed++;
}

static bool triage_result_consistent(const TriageItem *items, size_t n, size_t budget,
                                     const TriageResult *r) {
    size_t cost = 0, cnt = 0;
    uint64_t severity = 0;
    for (size_t i = 0; i < n; i++) {
        if (r->selected[i]) {
            cost += items[i].cost;
            severity += items[i].severity;
            cnt++;
        }
    }
    return cost <= budget && cost == r->total_cost &&
           severity == r->total_severity && cnt == r->selected_count;
}

static void test_knapsack_triage(void) {
    TriageResult dp, gr, bf;

    /* 1. Sinir durumlari: olay yok, butce 0, butce fazlasiyla yeterli */
    ASSERT_TRUE(triage_dynamic_programming(NULL, 0, 30, &dp), "DP bos liste");
    ASSERT_TRUE(dp.total_severity == 0 && dp.selected_count == 0, "Bos listede secim olmamali");
    triage_result_free(&dp);

    /* 2. Greedy tuzagi: en iyi oranli olay secilince digerleri sigmaz */
    const TriageItem trap[3] = { {22, 255}, {17, 180}, {13, 120} };
    ASSERT_TRUE(triage_dynamic_programming(trap, 3, 0, &dp), "DP sifir butce");
    ASSERT_TRUE(dp.selected_count == 0, "Sifir butcede secim olmamali");
    triage_result_free(&dp);
    ASSERT_TRUE(triage_dynamic_programming(trap, 3, SIZE_MAX, &dp), "DP cok buyuk butce");
    ASSERT_TRUE(dp.selected_count == 3, "Yeterli butcede tum olaylar secilmeli");
    triage_result_free(&dp);

    ASSERT_TRUE(triage_dynamic_programming(trap, 3, 30, &dp), "DP calismali");
    ASSERT_TRUE(triage_greedy(trap, 3, 30, &gr), "Greedy calismali");
    ASSERT_TRUE(dp.total_severity == 300, "DP optimal 300 puani bulmali");
    ASSERT_TRUE(gr.total_severity == 255, "Greedy 255 puanda kalmali");
    triage_result_free(&dp);
    triage_result_free(&gr);

    /* 3. 500 rastgele ornekte DP == kaba kuvvet ve Greedy <= DP */
    uint32_t state = 0x2468ACE1u;
    for (int t = 0; t < 500; t++) {
        TriageItem items[12];
        state ^= state << 13; state ^= state >> 17; state ^= state << 5;
        size_t n = 1 + state % 12;
        for (size_t i = 0; i < n; i++) {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            items[i].cost = 1 + state % 30;
            items[i].severity = (state >> 8) % 200;
        }
        size_t budget = (state >> 16) % 150;

        ASSERT_TRUE(triage_dynamic_programming(items, n, budget, &dp), "DP calismali");
        ASSERT_TRUE(triage_greedy(items, n, budget, &gr), "Greedy calismali");
        ASSERT_TRUE(triage_bruteforce(items, n, budget, &bf), "Kaba kuvvet calismali");
        ASSERT_TRUE(triage_result_consistent(items, n, budget, &dp), "DP secimi butceye uymali");
        ASSERT_TRUE(triage_result_consistent(items, n, budget, &gr), "Greedy secimi butceye uymali");
        ASSERT_TRUE(dp.total_severity == bf.total_severity, "DP kaba kuvvetle ayni optimumu bulmali");
        ASSERT_TRUE(gr.total_severity <= dp.total_severity, "Greedy optimali gecemez");
        triage_result_free(&dp);
        triage_result_free(&gr);
        triage_result_free(&bf);
    }

    printf("  [GECTI] Knapsack DP: sinir durumlari, greedy tuzagi ve 500 kaba kuvvet dogrulamasi\n");
    g_tests_passed++;
}

static void test_csv_roundtrip_and_memory(void) {
    LogDataset orig;
    log_dataset_init(&orig);
    ASSERT_TRUE(log_generate_synthetic(&orig, 250, 999u, NULL), "CSV testi veri uretimi");

    const char *tmp_path = "test_roundtrip_tmp.csv";
    ASSERT_TRUE(log_save_csv(tmp_path, &orig, true), "CSV yazma");

    LogDataset loaded;
    log_dataset_init(&loaded);
    size_t skipped = 999;
    ASSERT_TRUE(log_load_csv(tmp_path, &loaded, &skipped), "CSV okuma");
    remove(tmp_path);

    ASSERT_TRUE(skipped == 0, "Gecersiz satir olmamali");
    ASSERT_TRUE(loaded.count == orig.count, "Kayit sayisi birebir eslesmeli");
    for (size_t i = 0; i < orig.count; i++) {
        ASSERT_TRUE(loaded.records[i].timestamp == orig.records[i].timestamp &&
                    loaded.records[i].ip_addr   == orig.records[i].ip_addr &&
                    loaded.records[i].status_code == orig.records[i].status_code,
                    "CSV okunan alanlar orijinalle esit olmali");
    }

    log_dataset_free(&loaded);
    log_dataset_free(&orig);

    MemoryTracker mt;
    mem_tracker_get_stats(&mt);
    ASSERT_TRUE(mt.current_bytes == 0, "Test sonunda bellek sizintisi (memory leak) olmamali");

    printf("  [GECTI] CSV okuma/yazma butunlugu ve bellek sizintisi (0 byte) kontrolu\n");
    g_tests_passed++;
}

bool run_all_tests(void) {
    g_tests_passed = 0;
    g_tests_failed = 0;

    printf("\n=====================================================================\n");
    printf("  OTOMATIK DOGRULUK VE BIRIM TEST PAKETI\n");
    printf("=====================================================================\n");

    test_merge_sort_edge_and_stability();
    test_search_equivalence();
    test_sliding_window_cases_and_oracle();
    test_synthetic_ground_truth_detection();
    test_knapsack_triage();
    test_csv_roundtrip_and_memory();

    printf("---------------------------------------------------------------------\n");
    printf("  SONUC: %d gecti, %d basarisiz\n", g_tests_passed, g_tests_failed);
    printf("=====================================================================\n\n");

    return g_tests_failed == 0;
}
