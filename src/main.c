#include "log_types.h"
#include "algorithms.h"
#include "log_io.h"
#include "metrics.h"
#include "benchmark.h"
#include "tests.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

static void read_line(char *buf, size_t size) {
    if (!fgets(buf, (int)size, stdin)) {
        buf[0] = '\0';
        return;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
}

static void print_suspicious_table(const SuspiciousList *list, int64_t window_sec, size_t threshold) {
    printf("\n--- SLIDING WINDOW SUPHELI DONEM RAPORU (Pencere: %lld sn, Esik: >= %zu istek) ---\n",
           (long long)window_sec, threshold);
    printf("Calisma suresi: %.4f ms | Tespit edilen supheli donem sayisi: %zu\n",
           list->elapsed_ms, list->count);

    if (list->count == 0) {
        printf("Belirtilen kriterlerde esigi asan supheli donem tespit edilmedi.\n");
        return;
    }

    printf("--------------------------------------------------------------------------------------------------------------\n");
    printf("%-4s | %-15s | %-19s | %-19s | %-8s | %-10s | %-10s\n",
           "#", "Supheli IP", "Donem Baslangic", "Donem Bitis", "Zirve(W)", "Top.Istek", "Tetikleme");
    printf("--------------------------------------------------------------------------------------------------------------\n");

    char ip_buf[MAX_IP_STR_LEN];
    char t1[MAX_TIME_STR_LEN], t2[MAX_TIME_STR_LEN];
    for (size_t i = 0; i < list->count; i++) {
        const SuspiciousPeriod *p = &list->items[i];
        format_ipv4(p->ip_addr, ip_buf, sizeof(ip_buf));
        format_timestamp(p->period_start, t1, sizeof(t1));
        format_timestamp(p->period_end, t2, sizeof(t2));
        printf("%-4zu | %-15s | %-19s | %-19s | %-8zu | %-10zu | %-10zu\n",
               i + 1, ip_buf, t1, t2,
               p->peak_window_requests, p->total_requests_in_period, p->trigger_window_count);
    }
    printf("--------------------------------------------------------------------------------------------------------------\n");
}

static void print_dataset_summary(const LogDataset *ds) {
    if (ds->count == 0) {
        printf("[Bilgi] Yuklu log kaydi yok.\n");
        return;
    }
    int64_t min_ts = ds->records[0].timestamp;
    int64_t max_ts = ds->records[0].timestamp;
    for (size_t i = 1; i < ds->count; i++) {
        if (ds->records[i].timestamp < min_ts) min_ts = ds->records[i].timestamp;
        if (ds->records[i].timestamp > max_ts) max_ts = ds->records[i].timestamp;
    }
    char t1[MAX_TIME_STR_LEN], t2[MAX_TIME_STR_LEN];
    format_timestamp(min_ts, t1, sizeof(t1));
    format_timestamp(max_ts, t2, sizeof(t2));

    printf("[Ozet] Kayit sayisi: %zu | Durum: %s | Bellek: %.2f KB\n",
           ds->count, ds->is_sorted ? "SIRALI (Merge Sort)" : "SIRASIZ",
           (double)(ds->count * sizeof(LogRecord)) / 1024.0);
    printf("[Ozet] Zaman araligi: %s  -->  %s (Epoch: %lld .. %lld)\n",
           t1, t2, (long long)min_ts, (long long)max_ts);
}

static void run_analysis_query(LogDataset *ds, const char *ip_input,
                               int64_t start_ts, int64_t end_ts,
                               int64_t window_sec, size_t threshold) {
    if (ds->count == 0) {
        printf("[Hata] Once log verisi yukleyin veya uretin.\n");
        return;
    }

    bool all_ips = (strcmp(ip_input, "ALL") == 0 || strcmp(ip_input, "all") == 0 ||
                    strcmp(ip_input, "*") == 0);
    uint32_t target_ip = 0;
    if (!all_ips && !parse_ipv4(ip_input, &target_ip)) {
        printf("[Hata] Gecersiz IP adresi: %s\n", ip_input);
        return;
    }

    SortStats sort_stats = {0.0, 0, 0};
    if (!ds->is_sorted) {
        printf("\n[1/3] Kayitlar Merge Sort ile zaman sirasina diziliyor...\n");
        if (!merge_sort_by_time(ds->records, ds->count, &sort_stats)) {
            printf("[Hata] Merge Sort bellek yetersizligi!\n");
            return;
        }
        ds->is_sorted = true;
        printf("      Merge Sort suresi: %.4f ms | Karsilastirma: %zu | Ek bellek: %.2f KB\n",
               sort_stats.elapsed_ms, sort_stats.comparisons,
               (double)sort_stats.aux_memory_bytes / 1024.0);
    }

    char ts_s[MAX_TIME_STR_LEN], ts_e[MAX_TIME_STR_LEN];
    format_timestamp(start_ts, ts_s, sizeof(ts_s));
    format_timestamp(end_ts, ts_e, sizeof(ts_e));
    printf("\n[2/3] Zaman Araligi Sorgusu: [%s .. %s] | IP: %s\n",
           ts_s, ts_e, all_ips ? "TUM IP ADRESLERI" : ip_input);

    RangeQueryResult lin_res, bin_res;
    linear_search_range(ds->records, ds->count, start_ts, end_ts,
                        !all_ips, target_ip, true, &lin_res);
    binary_search_range(ds->records, ds->count, start_ts, end_ts,
                        !all_ips, target_ip, true, &bin_res);

    bool equal = verify_range_results_equal(&lin_res, &bin_res);
    double speedup = (bin_res.elapsed_ms > 1e-9) ? (lin_res.elapsed_ms / bin_res.elapsed_ms) : 0.0;

    printf("--------------------------------------------------------------------------------\n");
    printf("%-16s | %-10s | %-12s | %-14s\n", "Algoritma", "Bulunan", "Sure (ms)", "Karsilastirma");
    printf("--------------------------------------------------------------------------------\n");
    printf("%-16s | %-10zu | %12.6f | %-14zu\n",
           "Linear Search", lin_res.match_count, lin_res.elapsed_ms, lin_res.comparisons);
    printf("%-16s | %-10zu | %12.6f | %-14zu\n",
           "Binary Search", bin_res.match_count, bin_res.elapsed_ms, bin_res.comparisons);
    printf("--------------------------------------------------------------------------------\n");
    printf("Dogruluk kontrolu (Linear == Binary): %s | Hizlanma: %.2fx\n",
           equal ? "BASARILI (Birebir Esit)" : "HATA (Uyusmazlik!)", speedup);

    printf("\n[3/3] Sliding Window ile yogun istek tespiti yapiliyor...\n");
    SuspiciousList susp;
    suspicious_list_init(&susp);
    if (all_ips) {
        sliding_window_detect_all_ips(ds->records, ds->count, start_ts, end_ts,
                                      window_sec, threshold, &susp);
    } else {
        sliding_window_detect(bin_res.matches, bin_res.match_count,
                              target_ip, window_sec, threshold, &susp);
    }

    print_suspicious_table(&susp, window_sec, threshold);

    suspicious_list_free(&susp);
    range_result_free(&lin_res);
    range_result_free(&bin_res);
}

static void print_usage(const char *prog) {
    printf("Kullanim:\n");
    printf("  %s                                      -> Etkilesimli menu\n", prog);
    printf("  %s --test                               -> Otomatik dogruluk ve birim testleri\n", prog);
    printf("  %s --benchmark [ana.csv] [olcek.csv]    -> Kapsamli performans analizi\n", prog);
    printf("  %s --generate <N> <dosya.csv>           -> Sentetik web log dosyasi uret\n", prog);
    printf("  %s --analyze <dosya.csv> <IP|ALL> <baslangic> <bitis> <pencere_sn> <esik>\n", prog);
    printf("     Ornek: %s --analyze data/sample_access.csv ALL \"2026-12-21 08:00:00\" \"2026-12-21 10:00:00\" 10 15\n", prog);
}

static void run_interactive_menu(void) {
    LogDataset ds;
    log_dataset_init(&ds);
    char line[256];

    while (1) {
        printf("\n=====================================================================\n");
        printf("  BMT317 - SIBER GUVENLIK LOG ANALIZI VE TAKIP UYGULAMASI (C)\n");
        printf("  Algoritmalar: Merge Sort | Linear Search | Binary Search | Sliding Window\n");
        printf("=====================================================================\n");
        printf("  1. Sentetik Web Sunucusu Log Verisi Uret (ve CSV Kaydet)\n");
        printf("  2. CSV Log Dosyasindan Veri Yukle\n");
        printf("  3. Kayitlari Merge Sort ile Zaman Sirasina Diz\n");
        printf("  4. Belirli IP / Tum IP'ler Icin Supheli Yogunluk Analizi Yap\n");
        printf("  5. Kapsamli Performans Karsilastirmasi (100 .. 100.000 kayit)\n");
        printf("  6. Otomatik Dogruluk ve Birim Testlerini Calistir\n");
        printf("  7. Yuklu Veri Seti Ozetini Goster\n");
        printf("  0. Cikis\n");
        printf("---------------------------------------------------------------------\n");
        printf("Seciminiz: ");
        read_line(line, sizeof(line));
        int choice = atoi(line);

        if (choice == 0) {
            break;
        } else if (choice == 1) {
            printf("Uretilecek kayit sayisi (orn. 10000): ");
            read_line(line, sizeof(line));
            size_t n = (size_t)strtoull(line, NULL, 10);
            if (n == 0) n = 10000;

            SyntheticMetadata meta;
            if (log_generate_synthetic(&ds, n, 20260317u, &meta)) {
                printf("[+] %zu adet sentetik log kaydi uretildi (karisik sira).\n", ds.count);
                print_dataset_summary(&ds);
                if (meta.burst_count > 0) {
                    printf("[Bilgi] Enjekte edilen bilinen saldiri senaryolari:\n");
                    char ip_s[MAX_IP_STR_LEN], ts1[MAX_TIME_STR_LEN], ts2[MAX_TIME_STR_LEN];
                    for (size_t i = 0; i < meta.burst_count; i++) {
                        format_ipv4(meta.bursts[i].attacker_ip, ip_s, sizeof(ip_s));
                        format_timestamp(meta.bursts[i].burst_start, ts1, sizeof(ts1));
                        format_timestamp(meta.bursts[i].burst_end, ts2, sizeof(ts2));
                        printf("  - %-15s | %s .. %s | %zu istek (%s)\n",
                               ip_s, ts1, ts2, meta.bursts[i].injected_requests,
                               meta.bursts[i].attack_type);
                    }
                }
                printf("CSV dosyasina kaydetmek icin dosya yolu girin (atlamak icin Enter): ");
                read_line(line, sizeof(line));
                if (line[0] != '\0') {
                    if (log_save_csv(line, &ds, true)) {
                        printf("[+] Kaydedildi: %s\n", line);
                    } else {
                        printf("[Hata] Dosyaya yazilamadi: %s\n", line);
                    }
                }
            } else {
                printf("[Hata] Veri uretilemedi!\n");
            }
        } else if (choice == 2) {
            printf("CSV dosya yolu (orn. data/sample_access.csv): ");
            read_line(line, sizeof(line));
            size_t skipped = 0;
            if (log_load_csv(line, &ds, &skipped)) {
                printf("[+] Yuklendi: %zu kayit (atlanan gecersiz satir: %zu)\n", ds.count, skipped);
                print_dataset_summary(&ds);
            } else {
                printf("[Hata] Dosya acilamadi: %s\n", line);
            }
        } else if (choice == 3) {
            if (ds.count == 0) {
                printf("[Hata] Once veri yukleyin veya uretin.\n");
            } else {
                SortStats st;
                if (merge_sort_by_time(ds.records, ds.count, &st)) {
                    ds.is_sorted = true;
                    printf("[+] Merge Sort tamamlandi!\n");
                    printf("    Sure: %.4f ms | Karsilastirma: %zu | Ek Bellek: %.2f KB | Dogru Sirali: %s\n",
                           st.elapsed_ms, st.comparisons, (double)st.aux_memory_bytes / 1024.0,
                           is_sorted_by_time(ds.records, ds.count) ? "EVET" : "HAYIR");
                }
            }
        } else if (choice == 4) {
            if (ds.count == 0) {
                printf("[Hata] Once veri yukleyin veya uretin.\n");
                continue;
            }
            print_dataset_summary(&ds);

            char ip_buf[64], start_buf[64], end_buf[64];
            printf("Hedef IP adresi (orn. 192.168.1.45 veya tum IP'ler icin ALL): ");
            read_line(ip_buf, sizeof(ip_buf));
            if (ip_buf[0] == '\0') strcpy(ip_buf, "ALL");

            int64_t start_ts = 0, end_ts = 0;
            printf("Baslangic zamani (YYYY-MM-DD HH:MM:SS veya Unix epoch, varsayilan ilk kayit icin Enter): ");
            read_line(start_buf, sizeof(start_buf));
            if (start_buf[0] == '\0') {
                start_ts = ds.records[0].timestamp;
                for (size_t i = 1; i < ds.count; i++) {
                    if (ds.records[i].timestamp < start_ts) start_ts = ds.records[i].timestamp;
                }
            } else if (!parse_timestamp(start_buf, &start_ts)) {
                printf("[Hata] Gecersiz baslangic zamani!\n");
                continue;
            }

            printf("Bitis zamani (YYYY-MM-DD HH:MM:SS veya Unix epoch, varsayilan son kayit icin Enter): ");
            read_line(end_buf, sizeof(end_buf));
            if (end_buf[0] == '\0') {
                end_ts = ds.records[0].timestamp;
                for (size_t i = 1; i < ds.count; i++) {
                    if (ds.records[i].timestamp > end_ts) end_ts = ds.records[i].timestamp;
                }
            } else if (!parse_timestamp(end_buf, &end_ts)) {
                printf("[Hata] Gecersiz bitis zamani!\n");
                continue;
            }

            printf("Kayan pencere suresi (saniye, varsayilan 10): ");
            read_line(line, sizeof(line));
            int64_t win_sec = (line[0] != '\0') ? strtoll(line, NULL, 10) : 10;

            printf("Yogunluk esigi (pencere icindeki minimum istek sayisi, varsayilan 15): ");
            read_line(line, sizeof(line));
            size_t threshold = (line[0] != '\0') ? (size_t)strtoull(line, NULL, 10) : 15;

            run_analysis_query(&ds, ip_buf, start_ts, end_ts, win_sec, threshold);
        } else if (choice == 5) {
            run_full_benchmark("results/benchmark_results.csv", "results/query_scaling.csv");
        } else if (choice == 6) {
            run_all_tests();
        } else if (choice == 7) {
            print_dataset_summary(&ds);
        } else {
            printf("[Uyari] Gecersiz secim.\n");
        }
    }

    log_dataset_free(&ds);
}

int main(int argc, char **argv) {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
#endif

    if (argc == 1) {
        run_interactive_menu();
        return 0;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    }

    if (strcmp(argv[1], "--test") == 0) {
        return run_all_tests() ? 0 : 1;
    }

    if (strcmp(argv[1], "--benchmark") == 0) {
        const char *main_csv  = (argc >= 3) ? argv[2] : "results/benchmark_results.csv";
        const char *scale_csv = (argc >= 4) ? argv[3] : "results/query_scaling.csv";
        return run_full_benchmark(main_csv, scale_csv) ? 0 : 1;
    }

    if (strcmp(argv[1], "--generate") == 0 && argc >= 4) {
        size_t n = (size_t)strtoull(argv[2], NULL, 10);
        const char *out_path = argv[3];
        LogDataset ds;
        log_dataset_init(&ds);
        SyntheticMetadata meta;
        if (!log_generate_synthetic(&ds, n, 20260317u, &meta)) {
            printf("[Hata] Sentetik veri uretilemedi.\n");
            return 1;
        }
        if (!log_save_csv(out_path, &ds, true)) {
            printf("[Hata] CSV kaydedilemedi: %s\n", out_path);
            log_dataset_free(&ds);
            return 1;
        }
        printf("[+] %zu adet sentetik log kaydi kaydedildi: %s\n", ds.count, out_path);
        print_dataset_summary(&ds);
        log_dataset_free(&ds);
        return 0;
    }

    if (strcmp(argv[1], "--analyze") == 0 && argc >= 8) {
        const char *filepath = argv[2];
        const char *ip_str   = argv[3];
        int64_t start_ts = 0, end_ts = 0;
        if (!parse_timestamp(argv[4], &start_ts) || !parse_timestamp(argv[5], &end_ts)) {
            printf("[Hata] Gecersiz zaman damgasi argumani.\n");
            return 1;
        }
        int64_t win_sec  = strtoll(argv[6], NULL, 10);
        size_t threshold = (size_t)strtoull(argv[7], NULL, 10);

        LogDataset ds;
        log_dataset_init(&ds);
        size_t skipped = 0;
        if (!log_load_csv(filepath, &ds, &skipped)) {
            printf("[Hata] Dosya acilamadi: %s\n", filepath);
            return 1;
        }
        printf("[+] Yuklendi: %s (%zu kayit, atlanan: %zu)\n", filepath, ds.count, skipped);
        run_analysis_query(&ds, ip_str, start_ts, end_ts, win_sec, threshold);
        log_dataset_free(&ds);
        return 0;
    }

    print_usage(argv[0]);
    return 1;
}
