#include "math/nbtheory.h"
#include <cstdint>
#include <cstdio>

using namespace lbcrypto;

int main() {
    volatile int32_t i = -3;
    volatile uint32_t m = 1u << 20;

    uint32_t index = FindAutomorphismIndex2nComplex(i, m);
    printf("BUG#02 PoC: FindAutomorphismIndex2nComplex(-3, 2^20) = %u\n", index);
    return 0;
}
