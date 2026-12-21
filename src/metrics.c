#include "metrics.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#else
#include <time.h>
#include <stdio.h>
#include <unistd.h>
#endif

/* ---------------- Yuksek Cozunurluklu Zamanlayici ---------------- */

double timer_now_ms(void) {
#ifdef _WIN32
    static double inv_freq_ms = 0.0;
    if (inv_freq_ms == 0.0) {
        LARGE_INTEGER freq;
        QueryPerformanceFrequency(&freq);
        inv_freq_ms = 1000.0 / (double)freq.QuadPart;
    }
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart * inv_freq_ms;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
#endif
}

/* ---------------- Dinamik Bellek Takip Sistemi ---------------- */

/* 16-byte hizali baslik: gercek bellek boyutunu saklar */
typedef struct {
    size_t size;
    size_t magic;
} AllocHeader;

#define ALLOC_MAGIC 0x5A17C0DEu

static MemoryTracker g_tracker = {0, 0, 0, 0};

void mem_tracker_reset_peak(void) {
    g_tracker.peak_bytes = g_tracker.current_bytes;
}

void mem_tracker_get_stats(MemoryTracker *out) {
    if (!out) return;
    *out = g_tracker;
}

void *tracked_malloc(size_t size) {
    if (size == 0) size = 1;
    AllocHeader *hdr = (AllocHeader *)malloc(sizeof(AllocHeader) + size);
    if (!hdr) return NULL;
    hdr->size  = size;
    hdr->magic = ALLOC_MAGIC;
    g_tracker.current_bytes += size;
    g_tracker.total_allocations++;
    if (g_tracker.current_bytes > g_tracker.peak_bytes) {
        g_tracker.peak_bytes = g_tracker.current_bytes;
    }
    return (void *)(hdr + 1);
}

void *tracked_calloc(size_t count, size_t size) {
    size_t total = count * size;
    void *ptr = tracked_malloc(total);
    if (ptr) {
        memset(ptr, 0, total);
    }
    return ptr;
}

void *tracked_realloc(void *ptr, size_t new_size) {
    if (!ptr) return tracked_malloc(new_size);
    if (new_size == 0) {
        tracked_free(ptr);
        return NULL;
    }
    AllocHeader *old_hdr = ((AllocHeader *)ptr) - 1;
    size_t old_size = old_hdr->size;

    AllocHeader *new_hdr = (AllocHeader *)realloc(old_hdr, sizeof(AllocHeader) + new_size);
    if (!new_hdr) return NULL;

    new_hdr->size  = new_size;
    new_hdr->magic = ALLOC_MAGIC;
    g_tracker.current_bytes = g_tracker.current_bytes - old_size + new_size;
    if (g_tracker.current_bytes > g_tracker.peak_bytes) {
        g_tracker.peak_bytes = g_tracker.current_bytes;
    }
    return (void *)(new_hdr + 1);
}

void tracked_free(void *ptr) {
    if (!ptr) return;
    AllocHeader *hdr = ((AllocHeader *)ptr) - 1;
    if (hdr->magic == ALLOC_MAGIC) {
        if (g_tracker.current_bytes >= hdr->size) {
            g_tracker.current_bytes -= hdr->size;
        } else {
            g_tracker.current_bytes = 0;
        }
        g_tracker.total_frees++;
        hdr->magic = 0;
    }
    free(hdr);
}

size_t get_process_rss_bytes(void) {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return (size_t)pmc.WorkingSetSize;
    }
    return 0;
#else
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f) return 0;
    long size_pages = 0, rss_pages = 0;
    if (fscanf(f, "%ld %ld", &size_pages, &rss_pages) != 2) {
        fclose(f);
        return 0;
    }
    fclose(f);
    long page_size = sysconf(_SC_PAGESIZE);
    return (rss_pages > 0 && page_size > 0) ? (size_t)rss_pages * (size_t)page_size : 0;
#endif
}
