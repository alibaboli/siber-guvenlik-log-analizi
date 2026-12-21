#include "benchmark.h"
#include "algorithms.h"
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

        /* Tum 1000 sorgu icin birebir sonuc sayisi esitligi + ilk 10 sorguda tam kayit esitligi */
        for (size_t q = 0; q < NUM_QUERIES; q++) {
            bool collect = (q < 10);
            RangeQueryResult lr, br;
            linear_search_range(sorted.records, sorted.count,
                                queries[q].start_ts, queries[q].end_ts,
                                false, 0, collect, &lr);
            binary_search_range(sorted.records, sorted.count,
                                queries[q].start_ts, queries[q].end_ts,
                                false, 0, collect, &br);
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
