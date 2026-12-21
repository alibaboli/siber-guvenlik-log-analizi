#ifndef METRICS_H
#define METRICS_H

#include <stddef.h>
#include <stdint.h>

/*
 * Yuksek cozunurluklu zaman olcumu ve dinamik bellek kullanim takibi.
 * Windows: QueryPerformanceCounter / GetProcessMemoryInfo
 * POSIX  : clock_gettime(CLOCK_MONOTONIC)
 */

typedef struct {
    size_t current_bytes;
    size_t peak_bytes;
    size_t total_allocations;
    size_t total_frees;
} MemoryTracker;

/* Yuksek cozunurluklu saat (milisaniye cinsinden monotonik zaman) */
double timer_now_ms(void);

/* Bellek takip sistemi */
void   mem_tracker_reset_peak(void);
void   mem_tracker_get_stats(MemoryTracker *out);
void  *tracked_malloc(size_t size);
void  *tracked_calloc(size_t count, size_t size);
void  *tracked_realloc(void *ptr, size_t new_size);
void   tracked_free(void *ptr);

/* Isletim sistemi seviyesinde surecin anlik fiziksel bellek kullanimi (byte) */
size_t get_process_rss_bytes(void);

#endif /* METRICS_H */
