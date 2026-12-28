#include <cstdio>
#include <tfhe/lwe-functions.h>
#include <tfhe/lweparams.h>
#include <tfhe/lwesamples.h>

int main() {
    const double alpha = 1e-6;

    LweParams* big_params = new_LweParams(630, alpha, alpha);
    LweParams* small_params = new_LweParams(64, alpha, alpha);

    LweSample* dst = new_LweSample(small_params);
    LweSample* src = new_LweSample(big_params);

    lweCopy(dst, src, big_params);

    printf("BUG#20 PoC finished without sanitizer report (bug not triggered)\n");
    delete_LweSample(dst);
    delete_LweSample(src);
    delete_LweParams(big_params);
    delete_LweParams(small_params);
    return 0;
}
