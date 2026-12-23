#ifndef TRIAGE_H
#define TRIAGE_H

#include "log_types.h"
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/*
 * OLAY ONCELIKLENDIRME (Triage) - 0/1 KNAPSACK
 *
 * Problem: Sliding Window p adet supheli donem buldu, ancak guvenlik analistinin
 * yalnizca B dakikasi var. Her olay ya tamamen incelenir ya da hic incelenmez.
 * Toplam inceleme suresi B'yi asmadan toplam onem puani nasil en buyuk olur?
 *
 * Ayni problem uc farkli yaklasimla cozulur:
 *   - Dinamik programlama : her zaman optimal, O(p * B)
 *   - Acgozlu (greedy)    : hizli, O(p log p), optimal garantisi YOK
 *   - Kaba kuvvet         : optimal, O(2^p * p), yalnizca dogrulama icin
 */

typedef struct {
    size_t   cost;                  /* Tahmini inceleme suresi (dakika) */
    uint64_t severity;              /* Onem puani */
} TriageItem;

typedef struct {
    bool    *selected;              /* selected[i]: i. olay secildi mi? */
    size_t   selected_count;
    size_t   total_cost;
    uint64_t total_severity;
    size_t   aux_memory_bytes;      /* Algoritmanin ek calisma bellegi */
    double   elapsed_ms;
} TriageResult;

#define TRIAGE_BRUTEFORCE_MAX_ITEMS 20

/*
 * Supheli donemi knapsack ogesine cevirir (model varsayimlari):
 *   onem    = zirve istek + 2 * reddedilen istek (401/403/429)
 *   maliyet = 5 dk sabit + her 5 istek icin 1 dk (yukari yuvarlanir)
 */
TriageItem triage_item_from_period(const SuspiciousPeriod *period);

/* 0/1 Knapsack, tabulation (asagidan yukari). Zaman ve bellek: O(p * B) */
bool triage_dynamic_programming(const TriageItem *items, size_t count,
                                size_t budget, TriageResult *out);

/* Onem/maliyet oranina gore acgozlu secim. Zaman: O(p log p), bellek: O(p) */
bool triage_greedy(const TriageItem *items, size_t count,
                   size_t budget, TriageResult *out);

/* Tum alt kumeleri dener. count <= TRIAGE_BRUTEFORCE_MAX_ITEMS olmalidir */
bool triage_bruteforce(const TriageItem *items, size_t count,
                       size_t budget, TriageResult *out);

void triage_result_free(TriageResult *res);

#endif /* TRIAGE_H */
