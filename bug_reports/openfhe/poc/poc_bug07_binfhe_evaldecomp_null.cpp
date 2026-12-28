#include "binfhecontext.h"

using namespace lbcrypto;

int main() {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);

    LWECiphertext ct;

    cc.EvalDecomp(ct);
    return 0;
}
