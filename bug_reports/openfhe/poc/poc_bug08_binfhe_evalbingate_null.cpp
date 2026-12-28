#include "binfhecontext.h"

using namespace lbcrypto;

int main() {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);

    LWECiphertext ct1 = std::make_shared<LWECiphertextImpl>();
    LWECiphertext ct2;

    cc.EvalBinGate(AND, ct1, ct2);
    return 0;
}
