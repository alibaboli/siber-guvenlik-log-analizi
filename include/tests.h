#ifndef TESTS_H
#define TESTS_H

#include <stdbool.h>

/*
 * Otomatik birim ve dogruluk test paketi:
 * - Merge Sort siralama ve kararlilik (stability) testleri
 * - Linear Search vs Binary Search esdegerlik ve sinir durum testleri
 * - Sliding Window sinir durumlari ve O(m^2) brute-force dogrulamasi
 * - Knapsack DP: greedy tuzagi ve kaba kuvvet dogrulamasi
 * - Enjekte edilmis saldiri (ground truth) tespit dogrulamasi
 */
bool run_all_tests(void);

#endif /* TESTS_H */
