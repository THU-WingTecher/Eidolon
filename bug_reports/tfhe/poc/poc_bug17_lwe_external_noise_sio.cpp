#include <cstdint>
#include <cstdio>
#include <tfhe/lwe-functions.h>
#include <tfhe/lwekey.h>
#include <tfhe/lweparams.h>
#include <tfhe/lwesamples.h>

int main() {
    const int n = 630;
    const double alpha = 1e-6;
    LweParams* params = new_LweParams(n, alpha, alpha);
    LweKey* key = new_LweKey(params);
    LweSample* sample = new_LweSample(params);

    lweKeyGen(key);

    const Torus32 msgs[] = {INT32_MAX, INT32_MIN, INT32_MAX / 2, INT32_MIN / 2};
    for (int iter = 0; iter < 4000; ++iter) {
        Torus32 mu = msgs[iter % 4];
        lweSymEncryptWithExternalNoise(sample, mu, alpha, alpha, key);
    }

    printf("BUG#17 PoC finished without sanitizer report (bug not triggered)\n");
    delete_LweSample(sample);
    delete_LweKey(key);
    delete_LweParams(params);
    return 0;
}
