#include <cstdio>
#include <tfhe/tgsw.h>
#include <tfhe/tgsw_functions.h>
#include <tfhe/tlwe.h>

int main() {
    const int N = 1024;
    const int k = 1;
    const double alpha = 1e-6;
    const int l = 3;
    const int Bgbit = 10;

    TLweParams* tlwe_params = new_TLweParams(N, k, alpha, alpha);
    TGswParams* tgsw_params = new_TGswParams(l, Bgbit, tlwe_params);
    TGswSample* sample = new_TGswSample(tgsw_params);

    const int message = 4096;
    tGswAddMuIntH(sample, message, tgsw_params);

    printf("BUG#19 PoC finished without sanitizer report (bug not triggered)\n");
    delete_TGswSample(sample);
    delete_TGswParams(tgsw_params);
    delete_TLweParams(tlwe_params);
    return 0;
}
