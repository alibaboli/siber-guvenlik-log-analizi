#ifndef LOG_IO_H
#define LOG_IO_H

#include "log_types.h"
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/*
 * Log dosyasi okuma/yazma ve sentetik siber guvenlik log uretici.
 *
 * CSV formati:
 *   timestamp,ip,method,endpoint,status
 * Ornek satir:
 *   2026-12-21 10:15:32,192.168.1.45,POST,/login,401
 * veya Unix epoch:
 *   1797848132,192.168.1.45,POST,/login,401
 */

/* Sentetik veri uretimi sirasinda enjekte edilen bilinen saldiri bilgisi */
typedef struct {
    uint32_t attacker_ip;
    int64_t  burst_start;
    int64_t  burst_end;
    size_t   injected_requests;
    char     attack_type[32];
} InjectedBurst;

#define MAX_INJECTED_BURSTS 16

typedef struct {
    InjectedBurst bursts[MAX_INJECTED_BURSTS];
    size_t        burst_count;
    int64_t       min_timestamp;
    int64_t       max_timestamp;
} SyntheticMetadata;

/* CSV dosyasindan log yukle */
bool log_load_csv(const char *filepath, LogDataset *ds, size_t *skipped_lines);

/* Log dataset'ini CSV dosyasina kaydet */
bool log_save_csv(const char *filepath, const LogDataset *ds, bool iso_timestamps);

/*
 * Gercekci web sunucusu erisim loglari uretir:
 * - Normal kullanici trafigi (farkli IP havuzu, dusuk frekans)
 * - Belirli saldirgan IP'lerinden kisa sureli yogun istek (DoS / Brute-Force / API Scraping)
 * - Kayitlari deterministik Fisher-Yates karistirmasi ile sirasiz hale getirir
 *   (Merge Sort performansini gercekci olcmek icin)
 */
bool log_generate_synthetic(LogDataset *ds, size_t total_records,
                            uint32_t seed, SyntheticMetadata *meta);

#endif /* LOG_IO_H */
