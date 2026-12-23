#ifndef LOG_TYPES_H
#define LOG_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/*
 * BMT317 - Algoritmalar Donem Projesi
 * Konu: Siber Guvenlik Log Analizi ve Supheli Yogunluk Takibi
 *
 * Temel veri yapilari ve IP / zaman damgasi yardimci tanimlari.
 */

#define MAX_METHOD_LEN   8
#define MAX_PATH_LEN     48
#define MAX_IP_STR_LEN   16
#define MAX_TIME_STR_LEN 24

/* Tek bir web sunucusu erisim kaydi (Access Log Record) */
typedef struct {
    int64_t  timestamp;                 /* Unix epoch (saniye) */
    uint32_t ip_addr;                   /* IPv4 ag bayt sirasi degil, host sirali 32-bit tam sayi */
    uint32_t orig_index;                /* Orijinal sira numarasi (kararlilik / stability dogrulamasi icin) */
    uint16_t status_code;               /* HTTP durum kodu (200, 401, 403, 429, 500 vb.) */
    char     method[MAX_METHOD_LEN];    /* HTTP metodu (GET, POST, PUT, DELETE vb.) */
    char     endpoint[MAX_PATH_LEN];    /* Istek yapilan yol (/login, /api/data vb.) */
} LogRecord;

/* Dinamik log kaydi koleksiyonu */
typedef struct {
    LogRecord *records;
    size_t     count;
    size_t     capacity;
    bool       is_sorted;               /* Zaman damgasina gore sirali mi? */
} LogDataset;

/* Zaman araligi sorgu sonucu (Linear Search & Binary Search ortak cikti yapisi) */
typedef struct {
    LogRecord *matches;                 /* Eslesen kayitlarin kopyasi (veya NULL sadece sayimda) */
    size_t     match_count;             /* Eslesen kayit sayisi */
    size_t     comparisons;             /* Yapilan karsilastirma sayisi (deneysel karmasiklik) */
    double     elapsed_ms;              /* Sorgu calisma suresi (milisaniye) */
} RangeQueryResult;

/* Sliding Window algoritmasiyla tespit edilen supheli yogunluk donemi */
typedef struct {
    uint32_t ip_addr;                   /* Supheli IP adresi */
    int64_t  period_start;              /* Birlesik supheli donem baslangic zamani */
    int64_t  period_end;                /* Birlesik supheli donem bitis zamani */
    int64_t  peak_window_start;         /* En yogun pencerenin baslangic zamani */
    int64_t  peak_window_end;           /* En yogun pencerenin bitis zamani */
    size_t   peak_window_requests;      /* Pencere (W saniye) icindeki maksimum istek sayisi */
    size_t   total_requests_in_period;  /* Tum supheli donemdeki toplam istek sayisi */
    size_t   trigger_window_count;      /* Esigi asan kayan pencere adimi sayisi */
    size_t   denied_requests;           /* Donemdeki 401/403/429 yanitli istek sayisi */
} SuspiciousPeriod;

/* Supheli donem listesi */
typedef struct {
    SuspiciousPeriod *items;
    size_t            count;
    size_t            capacity;
    double            elapsed_ms;
} SuspiciousList;

/* IPv4 donusum yardimcilari */
bool parse_ipv4(const char *ip_str, uint32_t *out_ip);
void format_ipv4(uint32_t ip, char *buf, size_t buf_size);

/* Zaman damgasi donusum yardimcilari (Unix epoch <-> "YYYY-MM-DD HH:MM:SS" UTC) */
bool parse_timestamp(const char *str, int64_t *out_ts);
void format_timestamp(int64_t ts, char *buf, size_t buf_size);

/* Dataset ve sonuc listesi yasam dongusu */
void log_dataset_init(LogDataset *ds);
void log_dataset_free(LogDataset *ds);
bool log_dataset_reserve(LogDataset *ds, size_t new_cap);
bool log_dataset_push(LogDataset *ds, const LogRecord *rec);
bool log_dataset_clone(const LogDataset *src, LogDataset *dst);

void range_result_free(RangeQueryResult *res);

void suspicious_list_init(SuspiciousList *list);
void suspicious_list_free(SuspiciousList *list);
bool suspicious_list_push(SuspiciousList *list, const SuspiciousPeriod *item);

#endif /* LOG_TYPES_H */
