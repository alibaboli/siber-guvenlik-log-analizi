#ifndef BENCHMARK_H
#define BENCHMARK_H

#include <stddef.h>
#include <stdbool.h>

/*
 * BMT317 Yonerge Bolum 6 kapsaminda performans analizi:
 * - Onerilen veri buyuklukleri: 100, 1.000, 5.000, 10.000, 50.000 (+ 100.000 olceklenebilirlik)
 * - Merge Sort suresi ve ek bellek kullanimi
 * - Tek sorgu (Q=1) ve coklu sorgu (Q=100, Q=1000) senaryolari:
 *     Linear Search vs Binary Search (siralama dahil ve haric)
 *     Basabas sorgu sayisi (break-even Q*)
 * - Sliding Window tespit suresi ve dogruluk kontrolu
 * - CSV dosyasina disa aktarim
 */

typedef struct {
    size_t dataset_size;
    size_t struct_bytes;
    double dataset_mem_kb;
    double merge_sort_aux_kb;
    double merge_sort_ms;
    size_t merge_sort_comparisons;

    /* Tek sorgu (Q = 1) ortalamasi */
    double linear_single_ms;
    double binary_single_ms;
    double sort_plus_binary_single_ms;
    size_t linear_single_comparisons;
    size_t binary_single_comparisons;
    bool   single_query_exact_match;

    /* Coklu sorgu (Q = 100) */
    double linear_q100_ms;
    double binary_q100_only_ms;
    double sort_plus_binary_q100_ms;

    /* Coklu sorgu (Q = 1000) */
    double linear_q1000_ms;
    double binary_q1000_only_ms;
    double sort_plus_binary_q1000_ms;
    size_t break_even_queries;

    /* Sliding Window (tek IP & tum IP'ler) */
    double sliding_window_single_ip_ms;
    double sliding_window_all_ips_ms;
    size_t detected_suspicious_periods;
    bool   all_queries_verified;
} BenchmarkRow;

bool run_full_benchmark(const char *csv_output_path, const char *scaling_csv_path);

#endif /* BENCHMARK_H */
