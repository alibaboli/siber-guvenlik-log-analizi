#include "log_types.h"
#include "algorithms.h"
#include "triage.h"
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

#define MAX_GENERATED_RECORDS 10000000u
#define MAX_PARAMETER_VALUE   1000000000u

/* Yalnizca rakamlardan olusan ve [min_val, max_val] araligindaki sayiyi okur */
static bool parse_number(const char *str, size_t min_val, size_t max_val, size_t *out) {
    size_t value = 0;
    if (*str == '\0') return false;
    for (; *str; str++) {
        if (*str < '0' || *str > '9') return false;
        value = value * 10 + (size_t)(*str - '0');
        if (value > max_val) return false;
    }
    if (value < min_val) return false;
    *out = value;
    return true;
}

/* Menude sayi sorar; bos giriste varsayilani kullanir, gecersiz giriste false doner */
static bool ask_number(const char *prompt, size_t default_val,
                       size_t min_val, size_t max_val, size_t *out) {
    char buf[64];
    printf("%s (varsayilan %zu): ", prompt, default_val);
    read_line(buf, sizeof(buf));
    if (buf[0] == '\0') {
        *out = default_val;
        return true;
    }
    if (!parse_number(buf, min_val, max_val, out)) {
        printf("[Hata] Gecersiz sayi: %s (izin verilen aralik: %zu - %zu)\n",
               buf, min_val, max_val);
        return false;
    }
    return true;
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

#define DEFAULT_TRIAGE_BUDGET_MIN 30

/* Supheli donemleri sinirli analist suresine gore onceliklendirir (0/1 Knapsack) */
static void run_triage(const SuspiciousList *list, size_t budget_min) {
    printf("\n[4/4] Olay onceliklendirme (0/1 Knapsack) | Analist butcesi: %zu dk\n", budget_min);
    if (list->count == 0) {
        printf("Onceliklendirilecek supheli donem yok.\n");
        return;
    }

    TriageItem *items = (TriageItem *)tracked_malloc(list->count * sizeof(TriageItem));
    if (!items) {
        printf("[Hata] Onceliklendirme icin bellek yetersiz!\n");
        return;
    }
    for (size_t i = 0; i < list->count; i++) {
        items[i] = triage_item_from_period(&list->items[i]);
    }

    TriageResult dp, greedy;
    memset(&greedy, 0, sizeof(greedy));
    if (!triage_dynamic_programming(items, list->count, budget_min, &dp)) {
        printf("[Hata] DP tablosu icin bellek yetersiz!\n");
        tracked_free(items);
        return;
    }
    if (!triage_greedy(items, list->count, budget_min, &greedy)) {
        printf("[Hata] Greedy icin bellek yetersiz!\n");
        triage_result_free(&dp);
        tracked_free(items);
        return;
    }

    printf("--------------------------------------------------------------------------------\n");
    printf("%-4s | %-15s | %-19s | %-8s | %-8s | %-4s | %-6s\n",
           "#", "Supheli IP", "Donem Baslangic", "Sure(dk)", "Onem", "DP", "Greedy");
    printf("--------------------------------------------------------------------------------\n");
    for (size_t i = 0; i < list->count; i++) {
        char ip_buf[MAX_IP_STR_LEN], ts_buf[MAX_TIME_STR_LEN];
        format_ipv4(list->items[i].ip_addr, ip_buf, sizeof(ip_buf));
        format_timestamp(list->items[i].period_start, ts_buf, sizeof(ts_buf));
        printf("%-4zu | %-15s | %-19s | %-8zu | %-8llu | %-4s | %-6s\n",
               i + 1, ip_buf, ts_buf, items[i].cost, (unsigned long long)items[i].severity,
               dp.selected[i] ? "SEC" : "-", greedy.selected[i] ? "SEC" : "-");
    }
    printf("--------------------------------------------------------------------------------\n");
    printf("DP (optimal) : %zu olay | %zu dk | toplam onem %llu | %.4f ms\n",
           dp.selected_count, dp.total_cost, (unsigned long long)dp.total_severity, dp.elapsed_ms);
    printf("Greedy       : %zu olay | %zu dk | toplam onem %llu | %.4f ms\n",
           greedy.selected_count, greedy.total_cost,
           (unsigned long long)greedy.total_severity, greedy.elapsed_ms);
    if (dp.total_severity > 0) {
        printf("Greedy'nin optimale uzakligi: %%%.2f\n",
               100.0 * (double)(dp.total_severity - greedy.total_severity) / (double)dp.total_severity);
    }

    triage_result_free(&dp);
    triage_result_free(&greedy);
    tracked_free(items);
}

static bool run_analysis_query(LogDataset *ds, const char *ip_input,
                               int64_t start_ts, int64_t end_ts,
                               int64_t window_sec, size_t threshold,
                               size_t budget_min) {
    if (ds->count == 0) {
        printf("[Hata] Once log verisi yukleyin veya uretin.\n");
        return false;
    }

    bool all_ips = (strcmp(ip_input, "ALL") == 0 || strcmp(ip_input, "all") == 0 ||
                    strcmp(ip_input, "*") == 0);
    uint32_t target_ip = 0;
    if (!all_ips && !parse_ipv4(ip_input, &target_ip)) {
        printf("[Hata] Gecersiz IP adresi: %s\n", ip_input);
        return false;
    }

    SortStats sort_stats = {0.0, 0, 0};
    if (!ds->is_sorted) {
        printf("\n[1/4] Kayitlar Merge Sort ile zaman sirasina diziliyor...\n");
        if (!merge_sort_by_time(ds->records, ds->count, &sort_stats)) {
            printf("[Hata] Merge Sort bellek yetersizligi!\n");
            return false;
        }
        ds->is_sorted = true;
        printf("      Merge Sort suresi: %.4f ms | Karsilastirma: %zu | Ek bellek: %.2f KB\n",
               sort_stats.elapsed_ms, sort_stats.comparisons,
               (double)sort_stats.aux_memory_bytes / 1024.0);
    }

    char ts_s[MAX_TIME_STR_LEN], ts_e[MAX_TIME_STR_LEN];
    format_timestamp(start_ts, ts_s, sizeof(ts_s));
    format_timestamp(end_ts, ts_e, sizeof(ts_e));
    printf("\n[2/4] Zaman Araligi Sorgusu: [%s .. %s] | IP: %s\n",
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

    printf("\n[3/4] Sliding Window ile yogun istek tespiti yapiliyor...\n");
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
    run_triage(&susp, budget_min);

    suspicious_list_free(&susp);
    range_result_free(&lin_res);
    range_result_free(&bin_res);
    return true;
}

static void print_usage(const char *prog) {
    printf("Kullanim:\n");
    printf("  %s                                      -> Etkilesimli menu\n", prog);
    printf("  %s --test                               -> Otomatik dogruluk ve birim testleri\n", prog);
    printf("  %s --benchmark [ana.csv] [olcek.csv] [pencere.csv] [knapsack.csv] [kalite.csv]\n", prog);
    printf("                                             -> Kapsamli performans analizi\n");
    printf("  %s --generate <N> <dosya.csv>           -> Sentetik web log dosyasi uret\n", prog);
    printf("  %s --analyze <dosya.csv> <IP|ALL> <baslangic> <bitis> <pencere_sn> <esik> [butce_dk]\n", prog);
    printf("     Ornek: %s --analyze data/sample_access.csv ALL \"2026-12-21 08:00:00\" \"2026-12-21 10:00:00\" 10 15 30\n", prog);
}

static void run_interactive_menu(void) {
    LogDataset ds;
    log_dataset_init(&ds);
    char line[256];

    while (1) {
        printf("\n=====================================================================\n");
        printf("  BMT317 - SIBER GUVENLIK LOG ANALIZI VE TAKIP UYGULAMASI (C)\n");
        printf("  Algoritmalar: Merge Sort | Linear/Binary Search | Sliding Window | Knapsack DP\n");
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
        if (line[0] == '\0' && feof(stdin)) break;
        size_t choice = 0;
        if (!parse_number(line, 0, 7, &choice)) {
            printf("[Uyari] Gecersiz secim. Lutfen 0-7 arasinda bir sayi girin.\n");
            continue;
        }

        if (choice == 0) {
            break;
        } else if (choice == 1) {
            size_t n = 0;
            if (!ask_number("Uretilecek kayit sayisi", 10000, 1, MAX_GENERATED_RECORDS, &n)) continue;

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

            size_t win_sec = 0, threshold = 0, budget = 0;
            if (!ask_number("Kayan pencere suresi, saniye", 10, 1, MAX_PARAMETER_VALUE, &win_sec) ||
                !ask_number("Yogunluk esigi, penceredeki minimum istek", 15, 1, MAX_PARAMETER_VALUE, &threshold) ||
                !ask_number("Analistin inceleme butcesi, dakika", DEFAULT_TRIAGE_BUDGET_MIN, 0,
                            MAX_PARAMETER_VALUE, &budget)) {
                continue;
            }

            run_analysis_query(&ds, ip_buf, start_ts, end_ts, (int64_t)win_sec, threshold, budget);
        } else if (choice == 5) {
            run_full_benchmark("results/benchmark_results.csv", "results/query_scaling.csv");
            run_extended_benchmark("results/window_scaling.csv", "results/knapsack_results.csv",
                                   "results/detection_quality.csv");
        } else if (choice == 6) {
            run_all_tests();
        } else if (choice == 7) {
            print_dataset_summary(&ds);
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
        const char *win_csv   = (argc >= 5) ? argv[4] : "results/window_scaling.csv";
        const char *knap_csv  = (argc >= 6) ? argv[5] : "results/knapsack_results.csv";
        const char *qual_csv  = (argc >= 7) ? argv[6] : "results/detection_quality.csv";
        if (!run_full_benchmark(main_csv, scale_csv)) return 1;
        return run_extended_benchmark(win_csv, knap_csv, qual_csv) ? 0 : 1;
    }

    if (strcmp(argv[1], "--generate") == 0 && argc >= 4) {
        size_t n = 0;
        if (!parse_number(argv[2], 1, MAX_GENERATED_RECORDS, &n)) {
            printf("[Hata] Kayit sayisi 1 - %u araliginda olmali: %s\n", MAX_GENERATED_RECORDS, argv[2]);
            return 1;
        }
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
        size_t win_sec = 0, threshold = 0, budget = DEFAULT_TRIAGE_BUDGET_MIN;
        if (!parse_number(argv[6], 1, MAX_PARAMETER_VALUE, &win_sec) ||
            !parse_number(argv[7], 1, MAX_PARAMETER_VALUE, &threshold) ||
            (argc >= 9 && !parse_number(argv[8], 0, MAX_PARAMETER_VALUE, &budget))) {
            printf("[Hata] Pencere ve esik en az 1, butce en az 0 olan tam sayilar olmali.\n");
            return 1;
        }

        LogDataset ds;
        log_dataset_init(&ds);
        size_t skipped = 0;
        if (!log_load_csv(filepath, &ds, &skipped)) {
            printf("[Hata] Dosya acilamadi: %s\n", filepath);
            return 1;
        }
        printf("[+] Yuklendi: %s (%zu kayit, atlanan: %zu)\n", filepath, ds.count, skipped);
        bool ok = run_analysis_query(&ds, ip_str, start_ts, end_ts, (int64_t)win_sec, threshold, budget);
        log_dataset_free(&ds);
        return ok ? 0 : 1;
    }

    print_usage(argv[0]);
    return 1;
}
