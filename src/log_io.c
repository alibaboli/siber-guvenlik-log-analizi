#include "log_io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ---------------- Deterministik PRNG (xorshift32) ---------------- */
/* Deneylerin farkli platformlarda %100 tekrarlanabilir olmasi icin */
typedef struct {
    uint32_t state;
} RngState;

static uint32_t rng_next(RngState *rng) {
    uint32_t x = rng->state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng->state = x;
    return x;
}

static uint32_t rng_range(RngState *rng, uint32_t min_val, uint32_t max_val) {
    if (max_val <= min_val) return min_val;
    return min_val + (rng_next(rng) % (max_val - min_val + 1u));
}

/* ---------------- CSV Okuma / Yazma ---------------- */

static void trim_inplace(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\r' || s[len - 1] == '\n' ||
                       s[len - 1] == ' '  || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
    char *start = s;
    while (*start == ' ' || *start == '\t') start++;
    if (start != s) {
        memmove(s, start, strlen(start) + 1);
    }
}

bool log_load_csv(const char *filepath, LogDataset *ds, size_t *skipped_lines) {
    if (!filepath || !ds) return false;
    FILE *fp = fopen(filepath, "r");
    if (!fp) return false;

    log_dataset_free(ds);
    log_dataset_init(ds);

    char line[512];
    size_t skipped = 0;
    uint32_t row_idx = 0;
    bool first_line = true;

    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_inplace(line);
        if (line[0] == '\0' || line[0] == '#') continue;

        /* Baslik satirini atla (orn. "timestamp,ip,method,endpoint,status") */
        if (first_line) {
            first_line = false;
            if (strncmp(line, "timestamp", 9) == 0 || strncmp(line, "TIMESTAMP", 9) == 0) {
                continue;
            }
        }

        /* Virgul ile alanlari ayir (en az timestamp ve ip zorunlu) */
        char *cols[5] = {NULL, NULL, NULL, NULL, NULL};
        int col_count = 0;
        char *p = line;
        cols[col_count++] = p;
        while (*p && col_count < 5) {
            if (*p == ',') {
                *p = '\0';
                cols[col_count++] = p + 1;
            }
            p++;
        }

        if (col_count < 2) {
            skipped++;
            continue;
        }

        trim_inplace(cols[0]);
        trim_inplace(cols[1]);

        LogRecord rec;
        memset(&rec, 0, sizeof(rec));
        if (!parse_timestamp(cols[0], &rec.timestamp) ||
            !parse_ipv4(cols[1], &rec.ip_addr)) {
            skipped++;
            continue;
        }

        rec.orig_index = row_idx++;

        if (col_count >= 3 && cols[2][0] != '\0') {
            trim_inplace(cols[2]);
            strncpy(rec.method, cols[2], MAX_METHOD_LEN - 1);
        } else {
            strcpy(rec.method, "GET");
        }

        if (col_count >= 4 && cols[3][0] != '\0') {
            trim_inplace(cols[3]);
            strncpy(rec.endpoint, cols[3], MAX_PATH_LEN - 1);
        } else {
            strcpy(rec.endpoint, "/");
        }

        if (col_count >= 5 && cols[4][0] != '\0') {
            trim_inplace(cols[4]);
            int st = atoi(cols[4]);
            rec.status_code = (st >= 100 && st <= 599) ? (uint16_t)st : 200;
        } else {
            rec.status_code = 200;
        }

        if (!log_dataset_push(ds, &rec)) {
            fclose(fp);
            log_dataset_free(ds);
            return false;
        }
    }

    fclose(fp);
    if (skipped_lines) *skipped_lines = skipped;
    return true;
}

bool log_save_csv(const char *filepath, const LogDataset *ds, bool iso_timestamps) {
    if (!filepath || !ds) return false;
    FILE *fp = fopen(filepath, "w");
    if (!fp) return false;

    fprintf(fp, "timestamp,ip,method,endpoint,status\n");
    char ts_buf[MAX_TIME_STR_LEN];
    char ip_buf[MAX_IP_STR_LEN];

    for (size_t i = 0; i < ds->count; i++) {
        const LogRecord *r = &ds->records[i];
        format_ipv4(r->ip_addr, ip_buf, sizeof(ip_buf));
        if (iso_timestamps) {
            format_timestamp(r->timestamp, ts_buf, sizeof(ts_buf));
            fprintf(fp, "%s,%s,%s,%s,%u\n",
                    ts_buf, ip_buf, r->method, r->endpoint, (unsigned)r->status_code);
        } else {
            fprintf(fp, "%lld,%s,%s,%s,%u\n",
                    (long long)r->timestamp, ip_buf, r->method, r->endpoint, (unsigned)r->status_code);
        }
    }

    fclose(fp);
    return true;
}

/* ---------------- Sentetik Web Sunucusu Log Uretici ---------------- */

static uint32_t make_ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
}

bool log_generate_synthetic(LogDataset *ds, size_t total_records,
                            uint32_t seed, SyntheticMetadata *meta) {
    if (!ds) return false;
    log_dataset_free(ds);
    log_dataset_init(ds);

    if (meta) memset(meta, 0, sizeof(*meta));
    if (total_records == 0) return true;

    if (!log_dataset_reserve(ds, total_records)) return false;

    RngState rng = { seed ? seed : 20260317u };

    /* Baslangic zamani: 2026-12-21 08:00:00 UTC */
    int64_t base_ts = 0;
    parse_timestamp("2026-12-21 08:00:00", &base_ts);
    const int64_t span_sec = 7200; /* 2 saatlik izleme penceresi */

    /* Normal kullanici IP havuzu (200 farkli istemci) */
    const char *normal_methods[]   = {"GET", "GET", "GET", "POST", "HEAD"};
    const char *normal_endpoints[] = {
        "/", "/index.html", "/products", "/about", "/contact",
        "/api/v1/items", "/static/app.js", "/static/style.css", "/search"
    };
    const uint16_t normal_codes[]  = {200, 200, 200, 200, 200, 304, 404};

    /* Bilinen saldiri senaryolari (Veri buyuklugune gore olceklenen enjeksiyon) */
    typedef struct {
        uint32_t ip;
        int64_t  offset_sec;
        int64_t  duration_sec;
        size_t   count;
        const char *method;
        const char *endpoint;
        uint16_t status;
        const char *label;
    } AttackSpec;

    size_t burst1_cnt = (total_records >= 1000) ? 45 : (total_records >= 100 ? 18 : 0);
    size_t burst2_cnt = (total_records >= 1000) ? 60 : (total_records >= 100 ? 15 : 0);
    size_t burst3_cnt = (total_records >= 5000) ? 85 : 0;
    size_t burst4_cnt = (total_records >= 1000) ? 40 : 0; /* Ayni IP'den ikinci ayrik saldiri */

    AttackSpec specs[4] = {
        { make_ipv4(192, 168, 1, 45),  900,  8,  burst1_cnt, "POST", "/login",          401, "Brute-Force Login" },
        { make_ipv4(10,  0,   5, 99),  2700, 10, burst2_cnt, "GET",  "/api/v1/export",  429, "HTTP Flood / DoS"  },
        { make_ipv4(172, 16, 42, 77),  4800, 9,  burst3_cnt, "GET",  "/admin/panel",    403, "Directory Scan"    },
        { make_ipv4(192, 168, 1, 45),  5400, 7,  burst4_cnt, "POST", "/login",          401, "Brute-Force #2"    }
    };

    size_t total_attack = 0;
    for (int i = 0; i < 4; i++) total_attack += specs[i].count;
    if (total_attack > total_records) {
        /* Cok kucuk veri setinde saldiri sayisini guvenli sekilde sinirla */
        total_attack = 0;
        for (int i = 0; i < 4; i++) specs[i].count = 0;
    }

    size_t normal_count = total_records - total_attack;
    uint32_t seq = 0;

    /* 1. Normal arka plan trafigi uret */
    for (size_t i = 0; i < normal_count; i++) {
        LogRecord rec;
        memset(&rec, 0, sizeof(rec));
        rec.timestamp = base_ts + (int64_t)rng_range(&rng, 0, (uint32_t)span_sec);
        /* 203.0.113.1 - 203.0.113.200 (RFC 5737 TEST-NET-3 normal istemciler) */
        uint8_t host_octet = (uint8_t)rng_range(&rng, 1, 200);
        uint8_t net_octet  = (uint8_t)rng_range(&rng, 1, 4);
        rec.ip_addr = make_ipv4(203, 0, net_octet, host_octet);
        rec.orig_index = seq++;
        strncpy(rec.method, normal_methods[rng_next(&rng) % 5], MAX_METHOD_LEN - 1);
        strncpy(rec.endpoint, normal_endpoints[rng_next(&rng) % 9], MAX_PATH_LEN - 1);
        rec.status_code = normal_codes[rng_next(&rng) % 7];
        ds->records[ds->count++] = rec;
    }

    /* 2. Kisa sureli yogun saldiri (burst) kayitlarini enjekte et */
    for (int s = 0; s < 4; s++) {
        if (specs[s].count == 0) continue;
        int64_t b_start = base_ts + specs[s].offset_sec;
        int64_t b_end   = b_start + specs[s].duration_sec;

        if (meta && meta->burst_count < MAX_INJECTED_BURSTS) {
            InjectedBurst *b = &meta->bursts[meta->burst_count++];
            b->attacker_ip       = specs[s].ip;
            b->burst_start       = b_start;
            b->burst_end         = b_end;
            b->injected_requests = specs[s].count;
            strncpy(b->attack_type, specs[s].label, sizeof(b->attack_type) - 1);
        }

        for (size_t k = 0; k < specs[s].count; k++) {
            LogRecord rec;
            memset(&rec, 0, sizeof(rec));
            /* Esit yayilimli + kucuk rastgele sapmali yogun istekler */
            int64_t dt = (specs[s].count > 1)
                         ? (int64_t)((k * (size_t)specs[s].duration_sec) / (specs[s].count - 1))
                         : 0;
            rec.timestamp = b_start + dt;
            rec.ip_addr   = specs[s].ip;
            rec.orig_index = seq++;
            strncpy(rec.method, specs[s].method, MAX_METHOD_LEN - 1);
            strncpy(rec.endpoint, specs[s].endpoint, MAX_PATH_LEN - 1);
            rec.status_code = specs[s].status;
            ds->records[ds->count++] = rec;
        }
    }

    /* 3. Fisher-Yates karistirma: kayitlari gercek dagitik log akisi gibi sirasiz yap */
    for (size_t i = ds->count - 1; i > 0; i--) {
        size_t j = (size_t)(rng_next(&rng) % (uint32_t)(i + 1));
        LogRecord tmp = ds->records[i];
        ds->records[i] = ds->records[j];
        ds->records[j] = tmp;
    }

    /* Karistirma sonrasi orig_index'i mevcut girdi sirasina gore guncelle (kararlilik testi icin) */
    for (size_t i = 0; i < ds->count; i++) {
        ds->records[i].orig_index = (uint32_t)i;
    }

    ds->is_sorted = false;
    if (meta) {
        meta->min_timestamp = base_ts;
        meta->max_timestamp = base_ts + span_sec;
    }

    return true;
}
