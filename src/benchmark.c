#include "benchmark.h"
#include "algorithms.h"
#include "triage.h"
#include "log_io.h"
#include "metrics.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* Deterministik sorgu araliklari olustur (60 saniyelik pencere sorgulari) */
typedef struct {
    int64_t start_ts;
    int64_t end_ts;
} QueryWindow;

static void generate_queries(QueryWindow *queries, size_t q_count,
                             int64_t min_ts, int64_t max_ts,
                             int64_t query_span_sec) {
    int64_t usable_span = (max_ts - min_ts > query_span_sec)
                          ? (max_ts - min_ts - query_span_sec)
                          : 1;
    uint32_t state = 0x13579BDFu;
    for (size_t i = 0; i < q_count; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        int64_t offset = (int64_t)(state % (uint32_t)usable_span);
        queries[i].start_ts = min_ts + offset;
        queries[i].end_ts   = queries[i].start_ts + query_span_sec;
    }
}

bool run_full_benchmark(const char *csv_output_path, const char *scaling_csv_path) {
    const size_t sizes[] = { 100, 1000, 5000, 10000, 50000, 100000 };
    const size_t num_sizes = sizeof(sizes) / sizeof(sizes[0]);
    const size_t NUM_QUERIES = 1000;
    const int64_t QUERY_SPAN_SEC = 60; /* 1 dakikalik zaman araligi sorgulari */
    const int64_t SW_WINDOW_SEC  = 10; /* 10 saniyelik kayan pencere */
    const size_t  SW_THRESHOLD   = 10; /* 10 saniyede >= 10 istek -> supheli */

    QueryWindow *queries = (QueryWindow *)tracked_malloc(NUM_QUERIES * sizeof(QueryWindow));
    if (!queries) return false;

    BenchmarkRow rows[6];
    memset(rows, 0, sizeof(rows));

    printf("\n========================================================================================================\n");
    printf("  BMT317 - SIBER GUVENLIK LOG ANALIZI: KAPSAMLI PERFORMANS KARSILASTIRMASI\n");
    printf("  sizeof(LogRecord) = %zu byte | Sorgu Araligi = %lld sn | Sliding Window: W=%lld sn, Esik>=%zu\n",
           sizeof(LogRecord), (long long)QUERY_SPAN_SEC, (long long)SW_WINDOW_SEC, SW_THRESHOLD);
    printf("========================================================================================================\n\n");

    uint32_t attacker_ip = 0;
    parse_ipv4("192.168.1.45", &attacker_ip);

    for (size_t s = 0; s < num_sizes; s++) {
        size_t n = sizes[s];
        BenchmarkRow *row = &rows[s];
        row->dataset_size = n;
        row->struct_bytes = sizeof(LogRecord);
        row->dataset_mem_kb = (double)(n * sizeof(LogRecord)) / 1024.0;

        /* 1. Sentetik sirasiz veri uret */
        LogDataset unsorted;
        log_dataset_init(&unsorted);
        SyntheticMetadata meta;
        if (!log_generate_synthetic(&unsorted, n, 20260317u + (uint32_t)s, &meta)) {
            tracked_free(queries);
            return false;
        }

        generate_queries(queries, NUM_QUERIES, meta.min_timestamp, meta.max_timestamp, QUERY_SPAN_SEC);

        /* 2. Merge Sort olcumu (birden fazla tekrarla kararli ortalama) */
        size_t sort_reps = (n <= 1000) ? 30 : (n <= 10000 ? 10 : 5);
        double sort_total_ms = 0.0;
        SortStats last_sort_stats = {0.0, 0, 0};

        LogDataset sorted;
        log_dataset_init(&sorted);

        for (size_t r = 0; r < sort_reps; r++) {
            log_dataset_free(&sorted);
            if (!log_dataset_clone(&unsorted, &sorted)) {
                log_dataset_free(&unsorted);
                tracked_free(queries);
                return false;
            }
            SortStats st;
            if (!merge_sort_by_time(sorted.records, sorted.count, &st)) {
                log_dataset_free(&sorted);
                log_dataset_free(&unsorted);
                tracked_free(queries);
                return false;
            }
            sorted.is_sorted = true;
            sort_total_ms += st.elapsed_ms;
            last_sort_stats = st;
        }

        row->merge_sort_ms          = sort_total_ms / (double)sort_reps;
        row->merge_sort_comparisons = last_sort_stats.comparisons;
        row->merge_sort_aux_kb      = (double)last_sort_stats.aux_memory_bytes / 1024.0;

        /* 3. Dogruluk dogrulamasi (1000 sorgunun tamaminda Linear == Binary) */
        bool all_ok = true;
        size_t linear_cmp_sum = 0;
        size_t binary_cmp_sum = 0;

        /* Tek sorgu & coklu sorgu zamanlama:
         * Adil karsilastirma: Linear Search SIRASIZ veride calisabilir (siralama maliyeti = 0),
         * Binary Search SIRALI veride calisir (siralama maliyeti = Merge Sort).
         * Her ikisinde de aralik eslesmesi sayilir ve dogrulanir. */
        size_t lin_repeat_mult = (n <= 1000) ? 10 : 1;
        double t_lin_start = timer_now_ms();
        for (size_t rep = 0; rep < lin_repeat_mult; rep++) {
            for (size_t q = 0; q < NUM_QUERIES; q++) {
                RangeQueryResult lr;
                linear_search_range(unsorted.records, unsorted.count,
                                    queries[q].start_ts, queries[q].end_ts,
                                    false, 0, false, &lr);
                if (rep == 0) linear_cmp_sum += lr.comparisons;
            }
        }
        double lin_q1000_ms = (timer_now_ms() - t_lin_start) / (double)lin_repeat_mult;

        size_t bin_repeat_mult = 50; /* Binary search cok hizli oldugu icin 50x tekrarla hassas olc */
        double t_bin_start = timer_now_ms();
        for (size_t rep = 0; rep < bin_repeat_mult; rep++) {
            for (size_t q = 0; q < NUM_QUERIES; q++) {
                RangeQueryResult br;
                binary_search_range(sorted.records, sorted.count,
                                    queries[q].start_ts, queries[q].end_ts,
                                    false, 0, false, &br);
                if (rep == 0) binary_cmp_sum += br.comparisons;
            }
        }
        double bin_q1000_ms = (timer_now_ms() - t_bin_start) / (double)bin_repeat_mult;

        /* 1000 sorgunun tamaminda donen kayitlar birebir karsilastirilir */
        for (size_t q = 0; q < NUM_QUERIES; q++) {
            RangeQueryResult lr, br;
            linear_search_range(sorted.records, sorted.count,
                                queries[q].start_ts, queries[q].end_ts,
                                false, 0, true, &lr);
            binary_search_range(sorted.records, sorted.count,
                                queries[q].start_ts, queries[q].end_ts,
                                false, 0, true, &br);
            if (!verify_range_results_equal(&lr, &br)) {
                all_ok = false;
            }
            range_result_free(&lr);
            range_result_free(&br);
        }

        row->single_query_exact_match   = all_ok;
        row->all_queries_verified       = all_ok;
        row->linear_single_ms           = lin_q1000_ms / (double)NUM_QUERIES;
        row->binary_single_ms           = bin_q1000_ms / (double)NUM_QUERIES;
        row->sort_plus_binary_single_ms = row->merge_sort_ms + row->binary_single_ms;
        row->linear_single_comparisons  = linear_cmp_sum / NUM_QUERIES;
        row->binary_single_comparisons  = binary_cmp_sum / NUM_QUERIES;

        row->linear_q100_ms             = row->linear_single_ms * 100.0;
        row->binary_q100_only_ms        = row->binary_single_ms * 100.0;
        row->sort_plus_binary_q100_ms   = row->merge_sort_ms + row->binary_q100_only_ms;

        row->linear_q1000_ms            = lin_q1000_ms;
        row->binary_q1000_only_ms       = bin_q1000_ms;
        row->sort_plus_binary_q1000_ms  = row->merge_sort_ms + bin_q1000_ms;

        double diff_per_query = row->linear_single_ms - row->binary_single_ms;
        if (diff_per_query > 1e-9) {
            row->break_even_queries = (size_t)ceil(row->merge_sort_ms / diff_per_query);
            if (row->break_even_queries < 1) row->break_even_queries = 1;
        } else {
            row->break_even_queries = 0;
        }

        /* 4. Sliding Window (Tek IP: 192.168.1.45 & Tum IP'ler) */
        RangeQueryResult ip_slice;
        binary_search_range(sorted.records, sorted.count,
                            meta.min_timestamp, meta.max_timestamp,
                            true, attacker_ip, true, &ip_slice);

        size_t sw_reps = 200;
        double t_sw_single = timer_now_ms();
        SuspiciousList single_susp;
        suspicious_list_init(&single_susp);
        for (size_t rep = 0; rep < sw_reps; rep++) {
            suspicious_list_free(&single_susp);
            sliding_window_detect(ip_slice.matches, ip_slice.match_count,
                                  attacker_ip, SW_WINDOW_SEC, SW_THRESHOLD, &single_susp);
        }
        row->sliding_window_single_ip_ms = (timer_now_ms() - t_sw_single) / (double)sw_reps;
        suspicious_list_free(&single_susp);
        range_result_free(&ip_slice);

        size_t sw_all_reps = (n <= 10000) ? 10 : 3;
        double t_sw_all = timer_now_ms();
        SuspiciousList all_susp;
        suspicious_list_init(&all_susp);
        for (size_t rep = 0; rep < sw_all_reps; rep++) {
            suspicious_list_free(&all_susp);
            sliding_window_detect_all_ips(sorted.records, sorted.count,
                                          meta.min_timestamp, meta.max_timestamp,
                                          SW_WINDOW_SEC, SW_THRESHOLD, &all_susp);
        }
        row->sliding_window_all_ips_ms  = (timer_now_ms() - t_sw_all) / (double)sw_all_reps;
        row->detected_suspicious_periods = all_susp.count;
        suspicious_list_free(&all_susp);

        log_dataset_free(&sorted);
        log_dataset_free(&unsorted);
    }

    tracked_free(queries);

    /* ---------------- Konsol Tablolari ---------------- */

    printf("TABLO 1: Veri Boyutuna Gore Siralama, Bellek ve Tek Sorgu (Q = 1) Performansi\n");
    printf("--------------------------------------------------------------------------------------------------------\n");
    printf("%-8s | %-9s | %-9s | %-10s | %-11s | %-11s | %-11s | %-8s | %-6s\n",
           "N", "Veri(KB)", "EkBel(KB)", "Merge(ms)", "Lin Q1(ms)", "Bin Q1(ms)", "Srt+Bin1", "Lin/Bin", "Dogru");
    printf("--------------------------------------------------------------------------------------------------------\n");
    for (size_t s = 0; s < num_sizes; s++) {
        const BenchmarkRow *r = &rows[s];
        double speedup = (r->binary_single_ms > 1e-9) ? (r->linear_single_ms / r->binary_single_ms) : 0.0;
        printf("%-8zu | %9.2f | %9.2f | %10.4f | %11.6f | %11.6f | %11.4f | %7.1fx | %-6s\n",
               r->dataset_size, r->dataset_mem_kb, r->merge_sort_aux_kb,
               r->merge_sort_ms, r->linear_single_ms, r->binary_single_ms,
               r->sort_plus_binary_single_ms, speedup,
               r->all_queries_verified ? "EVET" : "HATA");
    }
    printf("--------------------------------------------------------------------------------------------------------\n\n");

    printf("TABLO 2: Coklu Sorgu (Q = 100 ve Q = 1000) & Basabas Noktasi (Break-Even Q*)\n");
    printf("--------------------------------------------------------------------------------------------------------\n");
    printf("%-8s | %-11s | %-11s | %-11s | %-11s | %-11s | %-10s | %-7s\n",
           "N", "Lin Q100", "Srt+Bin100", "Lin Q1000", "Bin1000", "Srt+Bin1000", "Q1000 Hiz", "Q*");
    printf("--------------------------------------------------------------------------------------------------------\n");
    for (size_t s = 0; s < num_sizes; s++) {
        const BenchmarkRow *r = &rows[s];
        double q1000_speedup = (r->sort_plus_binary_q1000_ms > 1e-9)
                               ? (r->linear_q1000_ms / r->sort_plus_binary_q1000_ms)
                               : 0.0;
        printf("%-8zu | %9.4fms | %9.4fms | %9.4fms | %9.4fms | %9.4fms | %9.2fx | %-7zu\n",
               r->dataset_size,
               r->linear_q100_ms, r->sort_plus_binary_q100_ms,
               r->linear_q1000_ms, r->binary_q1000_only_ms, r->sort_plus_binary_q1000_ms,
               q1000_speedup, r->break_even_queries);
    }
    printf("--------------------------------------------------------------------------------------------------------\n\n");

    printf("TABLO 3: Karsilastirma Sayilari ve Sliding Window Anomali Tespit Performansi\n");
    printf("--------------------------------------------------------------------------------------------------------\n");
    printf("%-8s | %-12s | %-10s | %-10s | %-13s | %-13s | %-10s\n",
           "N", "Merge Krs.", "Lin Krs.", "Bin Krs.", "SW TekIP(ms)", "SW TumIP(ms)", "Suph.Donem");
    printf("--------------------------------------------------------------------------------------------------------\n");
    for (size_t s = 0; s < num_sizes; s++) {
        const BenchmarkRow *r = &rows[s];
        printf("%-8zu | %12zu | %10zu | %10zu | %13.6f | %13.4f | %-10zu\n",
               r->dataset_size, r->merge_sort_comparisons,
               r->linear_single_comparisons, r->binary_single_comparisons,
               r->sliding_window_single_ip_ms, r->sliding_window_all_ips_ms,
               r->detected_suspicious_periods);
    }
    printf("--------------------------------------------------------------------------------------------------------\n\n");

    /* ---------------- CSV Disa Aktarim ---------------- */

    if (csv_output_path && csv_output_path[0] != '\0') {
        FILE *fp = fopen(csv_output_path, "w");
        if (fp) {
            fprintf(fp,
                "N,dataset_kb,merge_aux_kb,merge_sort_ms,merge_comparisons,"
                "linear_q1_ms,binary_q1_ms,sort_plus_binary_q1_ms,"
                "linear_cmp,binary_cmp,"
                "linear_q100_ms,binary_q100_only_ms,sort_plus_binary_q100_ms,"
                "linear_q1000_ms,binary_q1000_only_ms,sort_plus_binary_q1000_ms,"
                "break_even_q,sw_single_ip_ms,sw_all_ips_ms,suspicious_periods,verified\n");
            for (size_t s = 0; s < num_sizes; s++) {
                const BenchmarkRow *r = &rows[s];
                fprintf(fp,
                    "%zu,%.2f,%.2f,%.6f,%zu,%.6f,%.6f,%.6f,%zu,%zu,"
                    "%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%zu,%.6f,%.6f,%zu,%d\n",
                    r->dataset_size, r->dataset_mem_kb, r->merge_sort_aux_kb,
                    r->merge_sort_ms, r->merge_sort_comparisons,
                    r->linear_single_ms, r->binary_single_ms, r->sort_plus_binary_single_ms,
                    r->linear_single_comparisons, r->binary_single_comparisons,
                    r->linear_q100_ms, r->binary_q100_only_ms, r->sort_plus_binary_q100_ms,
                    r->linear_q1000_ms, r->binary_q1000_only_ms, r->sort_plus_binary_q1000_ms,
                    r->break_even_queries, r->sliding_window_single_ip_ms,
                    r->sliding_window_all_ips_ms, r->detected_suspicious_periods,
                    r->all_queries_verified ? 1 : 0);
            }
            fclose(fp);
            printf("[+] Ana performans tablosu kaydedildi: %s\n", csv_output_path);
        } else {
            printf("[!] Uyari: %s dosyasina yazilamadi.\n", csv_output_path);
        }
    }

    if (scaling_csv_path && scaling_csv_path[0] != '\0') {
        /* N = 50.000 icin sorgu sayisi Q'ya gore toplam maliyet tablosu */
        const BenchmarkRow *r50k = &rows[4];
        const size_t q_list[] = {1, 5, 10, 25, 50, 100, 250, 500, 1000, 2000};
        FILE *fp = fopen(scaling_csv_path, "w");
        if (fp) {
            fprintf(fp, "N,Q,linear_total_ms,sort_plus_binary_total_ms,binary_only_total_ms,winner\n");
            for (size_t i = 0; i < sizeof(q_list) / sizeof(q_list[0]); i++) {
                size_t q = q_list[i];
                double lin_t = r50k->linear_single_ms * (double)q;
                double bin_only = r50k->binary_single_ms * (double)q;
                double srt_bin = r50k->merge_sort_ms + bin_only;
                const char *winner = (srt_bin < lin_t) ? "MergeSort+BinarySearch" : "LinearSearch";
                fprintf(fp, "%zu,%zu,%.6f,%.6f,%.6f,%s\n",
                        r50k->dataset_size, q, lin_t, srt_bin, bin_only, winner);
            }
            fclose(fp);
            printf("[+] Sorgu olceklenme tablosu (N=50000) kaydedildi: %s\n", scaling_csv_path);
        }
    }

    return true;
}

/* =========================================================================
 * EK DENEYLER
 * ========================================================================= */

static uint32_t next_rand(uint32_t *state) {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static FILE *open_csv(const char *path) {
    FILE *fp = fopen(path, "w");
    if (!fp) printf("[!] Uyari: %s dosyasina yazilamadi.\n", path);
    return fp;
}

/* Deney A: tek IP'nin kayit sayisi m buyudukce Sliding Window ve kaba kuvvet */
static bool bench_window_scaling(const char *csv_path) {
    const size_t sizes[] = { 100, 1000, 5000, 10000, 50000, 100000 };
    const size_t BRUTE_MAX_M = 50000;
    const int64_t W = 10;
    const size_t  T = 10;

    FILE *fp = open_csv(csv_path);
    if (fp) fprintf(fp, "m,sliding_ms,sliding_ns_per_record,bruteforce_ms,periods,verified\n");

    printf("\nTABLO 5: Sliding Window'un m'ye Gore Olceklenmesi (tek IP, W=10 sn, Esik>=10)\n");
    printf("%-8s | %-12s | %-10s | %-14s | %-7s | %-6s\n",
           "m", "Sliding(ms)", "ns/kayit", "KabaKuvvet(ms)", "Donem", "Dogru");

    bool ok = true;
    for (size_t s = 0; ok && s < sizeof(sizes) / sizeof(sizes[0]); s++) {
        size_t m = sizes[s];
        LogRecord *recs = (LogRecord *)tracked_calloc(m, sizeof(LogRecord));
        if (!recs) { ok = false; break; }

        /* Istekler arasi 0-3 sn: pencere yogunlugu m'den bagimsizdir */
        uint32_t state = 0x1234ABCDu;
        int64_t ts = 0;
        for (size_t i = 0; i < m; i++) {
            ts += next_rand(&state) % 4;
            recs[i].timestamp = ts;
            recs[i].ip_addr = 1;
            recs[i].status_code = 200;
        }

        size_t reps = 2000000 / m;
        SuspiciousList list;
        suspicious_list_init(&list);
        double t0 = timer_now_ms();
        for (size_t r = 0; ok && r < reps; r++) {
            suspicious_list_free(&list);
            ok = sliding_window_detect(recs, m, 1, W, T, &list);
        }
        double sw_ms = (timer_now_ms() - t0) / (double)reps;

        size_t sw_triggers = 0, sw_max = 0;
        for (size_t i = 0; i < list.count; i++) {
            sw_triggers += list.items[i].trigger_window_count;
            if (list.items[i].peak_window_requests > sw_max) sw_max = list.items[i].peak_window_requests;
        }

        char brute_buf[32] = "";
        const char *verified = "-";
        if (m <= BRUTE_MAX_M) {
            size_t triggers = 0;
            t0 = timer_now_ms();
            size_t max_cnt = bruteforce_window_max_count(recs, m, W, &triggers, T);
            snprintf(brute_buf, sizeof(brute_buf), "%.6f", timer_now_ms() - t0);
            bool same = (triggers == sw_triggers) && (sw_triggers == 0 || max_cnt == sw_max);
            verified = same ? "EVET" : "HATA";
            if (!same) ok = false;
        }

        double ns = sw_ms * 1e6 / (double)m;
        printf("%-8zu | %12.6f | %10.2f | %14s | %-7zu | %-6s\n",
               m, sw_ms, ns, brute_buf[0] ? brute_buf : "-", list.count, verified);
        if (fp) fprintf(fp, "%zu,%.6f,%.2f,%s,%zu,%s\n", m, sw_ms, ns, brute_buf, list.count, verified);

        suspicious_list_free(&list);
        tracked_free(recs);
    }
    if (fp) fclose(fp);
    return ok;
}

/* Rastgele supheli donem uretip gercek puanlama modeliyle knapsack ogesine cevirir */
static void random_triage_items(TriageItem *items, size_t count, uint32_t *state) {
    for (size_t i = 0; i < count; i++) {
        SuspiciousPeriod p;
        memset(&p, 0, sizeof(p));
        p.total_requests_in_period = 15 + next_rand(state) % 186;             /* 15-200 */
        p.peak_window_requests = 15 + next_rand(state) % (p.total_requests_in_period - 14);
        p.denied_requests = next_rand(state) % (p.total_requests_in_period + 1);
        items[i] = triage_item_from_period(&p);
    }
}

/* Deney B: Knapsack DP vs Greedy vs kaba kuvvet */
static bool bench_knapsack(const char *csv_path) {
    /* Ilk bolum p'yi (B=120), ikinci bolum B'yi (p=1000) degistirir */
    const size_t cases[][2] = {
        {10, 120}, {15, 120}, {20, 120}, {50, 120}, {100, 120}, {500, 120}, {1000, 120}, {5000, 120},
        {1000, 60}, {1000, 240}, {1000, 480}, {1000, 960}
    };
    const size_t INSTANCES = 30;

    FILE *fp = open_csv(csv_path);
    if (fp) fprintf(fp, "p,budget_min,instances,dp_ms,greedy_ms,bruteforce_ms,dp_table_kb,"
                        "greedy_optimal_count,avg_gap_pct,max_gap_pct,verified\n");

    printf("\nTABLO 6: Olay Onceliklendirme - Knapsack DP vs Greedy (%zu rastgele ornek ortalamasi)\n", INSTANCES);
    printf("%-6s | %-5s | %-10s | %-10s | %-12s | %-10s | %-9s | %-9s | %-9s | %-6s\n",
           "p", "B(dk)", "DP(ms)", "Greedy(ms)", "KabaKuv.(ms)", "Tablo(KB)",
           "Gr.Opt.", "OrtFark%", "MaksFark%", "Dogru");

    bool ok = true;
    for (size_t c = 0; ok && c < sizeof(cases) / sizeof(cases[0]); c++) {
        size_t p = cases[c][0], budget = cases[c][1];
        bool brute = (p <= TRIAGE_BRUTEFORCE_MAX_ITEMS);
        TriageItem *items = (TriageItem *)tracked_malloc(p * sizeof(TriageItem));
        if (!items) { ok = false; break; }

        uint32_t state = 0x0BADF00Du + (uint32_t)c;
        double dp_ms = 0.0, gr_ms = 0.0, bf_ms = 0.0, gap_sum = 0.0, gap_max = 0.0;
        size_t optimal = 0, table_bytes = 0;

        for (size_t t = 0; ok && t < INSTANCES; t++) {
            random_triage_items(items, p, &state);
            TriageResult dp = {0}, gr = {0}, bf = {0};
            ok = triage_dynamic_programming(items, p, budget, &dp) &&
                 triage_greedy(items, p, budget, &gr) &&
                 (!brute || triage_bruteforce(items, p, budget, &bf));
            if (ok) {
                if (brute && bf.total_severity != dp.total_severity) ok = false;
                if (gr.total_severity > dp.total_severity) ok = false;
                dp_ms += dp.elapsed_ms;
                gr_ms += gr.elapsed_ms;
                bf_ms += bf.elapsed_ms;
                if (dp.aux_memory_bytes > table_bytes) table_bytes = dp.aux_memory_bytes;
                double gap = (dp.total_severity > 0)
                             ? 100.0 * ((double)dp.total_severity - (double)gr.total_severity)
                                     / (double)dp.total_severity
                             : 0.0;
                gap_sum += gap;
                if (gap > gap_max) gap_max = gap;
                if (gr.total_severity == dp.total_severity) optimal++;
            }
            triage_result_free(&dp);
            triage_result_free(&gr);
            triage_result_free(&bf);
        }
        tracked_free(items);
        if (!ok) {
            printf("[HATA] Knapsack deneyi basarisiz: p=%zu, B=%zu\n", p, budget);
            break;
        }

        double k = (double)INSTANCES;
        char brute_buf[32] = "";
        if (brute) snprintf(brute_buf, sizeof(brute_buf), "%.6f", bf_ms / k);
        const char *verified = brute ? "EVET" : "-";
        printf("%-6zu | %-5zu | %10.6f | %10.6f | %12s | %10.2f | %3zu/%-5zu | %9.2f | %9.2f | %-6s\n",
               p, budget, dp_ms / k, gr_ms / k, brute ? brute_buf : "-",
               (double)table_bytes / 1024.0, optimal, INSTANCES, gap_sum / k, gap_max, verified);
        if (fp) fprintf(fp, "%zu,%zu,%zu,%.6f,%.6f,%s,%.2f,%zu,%.4f,%.4f,%s\n",
                        p, budget, INSTANCES, dp_ms / k, gr_ms / k, brute_buf,
                        (double)table_bytes / 1024.0, optimal, gap_sum / k, gap_max, verified);
    }
    if (fp) fclose(fp);
    return ok;
}

/* Kalite senaryosuna, baslangici rastgele olan bir istek dizisi ekler */
static bool add_requests(LogDataset *ds, uint32_t *state, int64_t min_ts, const char *ip,
                         size_t count, uint32_t span_sec, const char *endpoint,
                         uint16_t status, InjectedBurst *truth) {
    LogRecord rec;
    memset(&rec, 0, sizeof(rec));
    if (!parse_ipv4(ip, &rec.ip_addr)) return false;
    strcpy(rec.method, "GET");
    strncpy(rec.endpoint, endpoint, MAX_PATH_LEN - 1);
    rec.status_code = status;

    int64_t start = min_ts + next_rand(state) % 6800;
    for (size_t k = 0; k < count; k++) {
        rec.timestamp = start + (int64_t)(k * span_sec / (count - 1));
        rec.orig_index = (uint32_t)ds->count;
        if (!log_dataset_push(ds, &rec)) return false;
    }
    if (truth) {
        memset(truth, 0, sizeof(*truth));
        truth->attacker_ip = rec.ip_addr;
        truth->burst_start = start;
        truth->burst_end   = start + span_sec;
        truth->injected_requests = count;
    }
    return true;
}

/* 10.000 kayit + 4 guclu saldiri uzerine 2 zayif saldiri ve 5 yogun mesru istemci ekler */
static bool build_quality_dataset(LogDataset *ds, uint32_t seed, SyntheticMetadata *meta) {
    if (!log_generate_synthetic(ds, 10000, seed, meta)) return false;
    uint32_t state = seed ^ 0x5EED5EEDu;
    int64_t t0 = meta->min_timestamp;
    InjectedBurst *b = meta->bursts;

    bool ok =
        /* Saldiri: kisa ve kucuk parola denemesi; yavas parola denemesi (2 sn'de 1) */
        add_requests(ds, &state, t0, "198.51.100.10", 12, 8,   "/login", 401, &b[meta->burst_count]) &&
        add_requests(ds, &state, t0, "198.51.100.20", 60, 118, "/login", 401, &b[meta->burst_count + 1]) &&
        /* Mesru: cok kaynakli sayfa yukleyen 3 tarayici */
        add_requests(ds, &state, t0, "192.0.2.1", 20, 3, "/static/app.js", 200, NULL) &&
        add_requests(ds, &state, t0, "192.0.2.2", 20, 3, "/static/app.js", 200, NULL) &&
        add_requests(ds, &state, t0, "192.0.2.3", 20, 3, "/static/app.js", 200, NULL) &&
        /* Mesru: saniyede 1 istek atan izleme servisi; NAT arkasindaki ofis */
        add_requests(ds, &state, t0, "192.0.2.4", 300, 299, "/health", 200, NULL) &&
        add_requests(ds, &state, t0, "192.0.2.5", 40, 30, "/products", 200, NULL);
    if (!ok) return false;
    meta->burst_count += 2;
    return merge_sort_by_time(ds->records, ds->count, NULL);
}

/* Deney C: pencere ve esik secimine gore precision / recall */
static bool bench_quality(const char *csv_path) {
    const int64_t windows[] = { 5, 10, 30 };
    const size_t thresholds[] = { 10, 15, 20, 30 };
    const uint32_t SEEDS = 20;
    size_t tp[3][4] = {{0}}, fn[3][4] = {{0}}, fp_cnt[3][4] = {{0}}, hit[3][4] = {{0}};

    for (uint32_t s = 0; s < SEEDS; s++) {
        LogDataset ds;
        log_dataset_init(&ds);
        SyntheticMetadata meta;
        if (!build_quality_dataset(&ds, 5000u + s, &meta)) {
            log_dataset_free(&ds);
            return false;
        }
        for (size_t w = 0; w < 3; w++) {
            for (size_t t = 0; t < 4; t++) {
                SuspiciousList list;
                if (!sliding_window_detect_all_ips(ds.records, ds.count, INT64_MIN, INT64_MAX,
                                                   windows[w], thresholds[t], &list)) {
                    log_dataset_free(&ds);
                    return false;
                }
                bool caught[MAX_INJECTED_BURSTS] = {false};
                for (size_t d = 0; d < list.count; d++) {
                    bool matched = false;
                    for (size_t b = 0; b < meta.burst_count; b++) {
                        if (list.items[d].ip_addr == meta.bursts[b].attacker_ip &&
                            list.items[d].period_start <= meta.bursts[b].burst_end &&
                            list.items[d].period_end >= meta.bursts[b].burst_start) {
                            caught[b] = true;
                            matched = true;
                        }
                    }
                    if (matched) hit[w][t]++;
                    else         fp_cnt[w][t]++;
                }
                for (size_t b = 0; b < meta.burst_count; b++) {
                    if (caught[b]) tp[w][t]++;
                    else           fn[w][t]++;
                }
                suspicious_list_free(&list);
            }
        }
        log_dataset_free(&ds);
    }

    FILE *fp = open_csv(csv_path);
    if (fp) fprintf(fp, "window_sec,threshold,attacks,caught,missed,false_alarms,precision,recall,f1\n");
    printf("\nTABLO 7: Tespit Kalitesi (%u farkli veri seti; her birinde 6 saldiri, 5 yogun mesru istemci)\n",
           (unsigned)SEEDS);
    printf("%-6s | %-5s | %-10s | %-8s | %-11s | %-9s | %-6s | %-6s\n",
           "W(sn)", "Esik", "Yakalanan", "Kacan", "YanlisAlarm", "Precision", "Recall", "F1");
    for (size_t w = 0; w < 3; w++) {
        for (size_t t = 0; t < 4; t++) {
            size_t attacks = tp[w][t] + fn[w][t];
            size_t alarms = hit[w][t] + fp_cnt[w][t];
            double prec = alarms ? (double)hit[w][t] / (double)alarms : 0.0;
            double rec  = attacks ? (double)tp[w][t] / (double)attacks : 0.0;
            double f1   = (prec + rec > 0.0) ? 2.0 * prec * rec / (prec + rec) : 0.0;
            printf("%-6lld | %-5zu | %4zu/%-5zu | %-8zu | %-11zu | %9.3f | %6.3f | %6.3f\n",
                   (long long)windows[w], thresholds[t], tp[w][t], attacks, fn[w][t],
                   fp_cnt[w][t], prec, rec, f1);
            if (fp) fprintf(fp, "%lld,%zu,%zu,%zu,%zu,%zu,%.4f,%.4f,%.4f\n",
                            (long long)windows[w], thresholds[t], attacks, tp[w][t], fn[w][t],
                            fp_cnt[w][t], prec, rec, f1);
        }
    }
    if (fp) fclose(fp);
    return true;
}

bool run_extended_benchmark(const char *window_csv, const char *knapsack_csv,
                            const char *quality_csv) {
    return bench_window_scaling(window_csv) &&
           bench_knapsack(knapsack_csv) &&
           bench_quality(quality_csv);
}
