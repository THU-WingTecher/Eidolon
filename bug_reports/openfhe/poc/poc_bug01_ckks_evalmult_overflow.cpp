#include "openfhe.h"
#include <iostream>
#include <vector>

using namespace lbcrypto;

int main() {
    CCParams<CryptoContextCKKSRNS> params;
    params.SetMultiplicativeDepth(1);
    params.SetScalingModSize(59);
    params.SetBatchSize(8);
    params.SetRingDim(64);
    params.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(params);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    std::vector<double> vals{1.0, 2.0, 3.0, 4.0};
    auto pt = cc->MakeCKKSPackedPlaintext(vals);
    auto ct = cc->Encrypt(keys.publicKey, pt);

    auto ctOut = cc->EvalMult(ct, 1.0);

    Plaintext dec;
    cc->Decrypt(keys.secretKey, ctOut, &dec);
    dec->SetLength(4);
    std::cout << "BUG#01 PoC input  (1, 2, 3, 4)" << std::endl;
    std::cout << "BUG#01 PoC output " << dec << std::endl;
    std::cout << "Expected on v1.2.1: slot 0 wraps to -1 (silent overflow)" << std::endl;
    return 0;
}
