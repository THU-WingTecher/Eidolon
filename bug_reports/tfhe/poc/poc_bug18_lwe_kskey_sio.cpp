#include <cstdio>
#include <tfhe/lwe-functions.h>
#include <tfhe/lwekey.h>
#include <tfhe/lwekeyswitch.h>
#include <tfhe/lweparams.h>

int main() {
    const int n_in = 630;
    const int n_out = 630;
    const int t = 8;
    const int basebit = 2;
    const double alpha = 1e-6;

    LweParams* params_in = new_LweParams(n_in, alpha, alpha);
    LweParams* params_out = new_LweParams(n_out, alpha, alpha);
    LweKey* key_in = new_LweKey(params_in);
    LweKey* key_out = new_LweKey(params_out);

    lweKeyGen(key_in);
    lweKeyGen(key_out);

    LweKeySwitchKey* ks = new_LweKeySwitchKey(n_in, t, basebit, params_out);
    lweCreateKeySwitchKey(ks, key_in, key_out);

    printf("BUG#18 PoC finished without sanitizer report (bug not triggered)\n");
    delete_LweKeySwitchKey(ks);
    delete_LweKey(key_in);
    delete_LweKey(key_out);
    delete_LweParams(params_in);
    delete_LweParams(params_out);
    return 0;
}
