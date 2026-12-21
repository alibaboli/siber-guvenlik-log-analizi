#include "log_types.h"
#include "metrics.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ---------------- IPv4 Donusumleri ---------------- */

bool parse_ipv4(const char *ip_str, uint32_t *out_ip) {
    if (!ip_str || !out_ip) return false;
    unsigned int a = 0, b = 0, c = 0, d = 0;
    char trailing = '\0';
    int matched = sscanf(ip_str, " %u.%u.%u.%u %c", &a, &b, &c, &d, &trailing);
    if (matched != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    *out_ip = ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
    return true;
}

void format_ipv4(uint32_t ip, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) return;
    snprintf(buf, buf_size, "%u.%u.%u.%u",
             (ip >> 24) & 0xFFu,
             (ip >> 16) & 0xFFu,
             (ip >> 8)  & 0xFFu,
             ip & 0xFFu);
}

/* ---------------- Tasinabilir UTC Tarih/Saat Donusumleri ---------------- */

/* Howard Hinnant algoritmasi: (Y, M, D) -> 1970-01-01'den itibaren gun sayisi */
static int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= (m <= 2) ? 1 : 0;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153u * (m + (m > 2 ? (unsigned)-3 : 9u)) + 2u) / 5u + d - 1u;
    unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

/* Howard Hinnant algoritmasi: 1970-01-01'den itibaren gun sayisi -> (Y, M, D) */
static void civil_from_days(int64_t z, int *out_y, unsigned *out_m, unsigned *out_d) {
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = (int64_t)yoe + era * 400;
    unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    unsigned mp = (5u * doy + 2u) / 153u;
    unsigned d = doy - (153u * mp + 2u) / 5u + 1u;
    unsigned m = mp + (mp < 10u ? 3u : (unsigned)-9);
    y += (m <= 2u) ? 1 : 0;
    *out_y = (int)y;
    *out_m = m;
    *out_d = d;
}

static bool is_leap_year(int y) {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

static unsigned days_in_month(int y, unsigned m) {
    static const unsigned dm[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m < 1 || m > 12) return 0;
    if (m == 2 && is_leap_year(y)) return 29;
    return dm[m - 1];
}

bool parse_timestamp(const char *str, int64_t *out_ts) {
    if (!str || !out_ts) return false;
    while (*str && isspace((unsigned char)*str)) str++;
    if (*str == '\0') return false;

    /* 1. Format: YYYY-MM-DD HH:MM:SS veya YYYY-MM-DDTHH:MM:SS */
    int year = 0;
    unsigned mon = 0, day = 0, hour = 0, min = 0, sec = 0;
    char sep = '\0', trailing = '\0';
    int n = sscanf(str, "%d-%u-%u%c%u:%u:%u %c",
                   &year, &mon, &day, &sep, &hour, &min, &sec, &trailing);
    if (n == 7 && (sep == ' ' || sep == 'T' || sep == 't')) {
        if (year < 1970 || year > 2100) return false;
        if (mon < 1 || mon > 12) return false;
        if (day < 1 || day > days_in_month(year, mon)) return false;
        if (hour > 23 || min > 59 || sec > 59) return false;
        int64_t days = days_from_civil(year, mon, day);
        *out_ts = days * 86400 + (int64_t)hour * 3600 + (int64_t)min * 60 + (int64_t)sec;
        return true;
    }

    /* 2. Format: Saf Unix epoch (saniye) */
    char *endptr = NULL;
    long long val = strtoll(str, &endptr, 10);
    if (endptr == str) return false;
    while (*endptr && isspace((unsigned char)*endptr)) endptr++;
    if (*endptr != '\0') return false;
    if (val < 0) return false;
    *out_ts = (int64_t)val;
    return true;
}

void format_timestamp(int64_t ts, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) return;
    int64_t days = ts / 86400;
    int64_t rem  = ts % 86400;
    if (rem < 0) {
        rem += 86400;
        days -= 1;
    }
    int year = 1970;
    unsigned mon = 1, day = 1;
    civil_from_days(days, &year, &mon, &day);
    unsigned hour = (unsigned)(rem / 3600);
    unsigned min  = (unsigned)((rem % 3600) / 60);
    unsigned sec  = (unsigned)(rem % 60);
    snprintf(buf, buf_size, "%04d-%02u-%02u %02u:%02u:%02u",
             year, mon, day, hour, min, sec);
}

/* ---------------- Dataset Yonetimi ---------------- */

void log_dataset_init(LogDataset *ds) {
    if (!ds) return;
    ds->records   = NULL;
    ds->count     = 0;
    ds->capacity  = 0;
    ds->is_sorted = false;
}

void log_dataset_free(LogDataset *ds) {
    if (!ds) return;
    tracked_free(ds->records);
    ds->records   = NULL;
    ds->count     = 0;
    ds->capacity  = 0;
    ds->is_sorted = false;
}

bool log_dataset_reserve(LogDataset *ds, size_t new_cap) {
    if (!ds) return false;
    if (new_cap <= ds->capacity) return true;
    LogRecord *new_mem = (LogRecord *)tracked_realloc(ds->records, new_cap * sizeof(LogRecord));
    if (!new_mem) return false;
    ds->records  = new_mem;
    ds->capacity = new_cap;
    return true;
}

bool log_dataset_push(LogDataset *ds, const LogRecord *rec) {
    if (!ds || !rec) return false;
    if (ds->count == ds->capacity) {
        size_t next_cap = (ds->capacity == 0) ? 1024 : ds->capacity * 2;
        if (!log_dataset_reserve(ds, next_cap)) return false;
    }
    ds->records[ds->count++] = *rec;
    ds->is_sorted = false;
    return true;
}

bool log_dataset_clone(const LogDataset *src, LogDataset *dst) {
    if (!src || !dst) return false;
    log_dataset_init(dst);
    if (src->count == 0) {
        dst->is_sorted = src->is_sorted;
        return true;
    }
    if (!log_dataset_reserve(dst, src->count)) return false;
    memcpy(dst->records, src->records, src->count * sizeof(LogRecord));
    dst->count     = src->count;
    dst->is_sorted = src->is_sorted;
    return true;
}

/* ---------------- Sorgu ve Supheli Donem Listeleri ---------------- */

void range_result_free(RangeQueryResult *res) {
    if (!res) return;
    tracked_free(res->matches);
    res->matches     = NULL;
    res->match_count = 0;
    res->comparisons = 0;
    res->elapsed_ms  = 0.0;
}

void suspicious_list_init(SuspiciousList *list) {
    if (!list) return;
    list->items      = NULL;
    list->count      = 0;
    list->capacity   = 0;
    list->elapsed_ms = 0.0;
}

void suspicious_list_free(SuspiciousList *list) {
    if (!list) return;
    tracked_free(list->items);
    list->items      = NULL;
    list->count      = 0;
    list->capacity   = 0;
    list->elapsed_ms = 0.0;
}

bool suspicious_list_push(SuspiciousList *list, const SuspiciousPeriod *item) {
    if (!list || !item) return false;
    if (list->count == list->capacity) {
        size_t next_cap = (list->capacity == 0) ? 16 : list->capacity * 2;
        SuspiciousPeriod *new_mem =
            (SuspiciousPeriod *)tracked_realloc(list->items, next_cap * sizeof(SuspiciousPeriod));
        if (!new_mem) return false;
        list->items    = new_mem;
        list->capacity = next_cap;
    }
    list->items[list->count++] = *item;
    return true;
}
