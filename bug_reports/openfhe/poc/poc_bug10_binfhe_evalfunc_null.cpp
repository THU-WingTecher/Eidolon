#include "binfhecontext.h"
#include <vector>

using namespace lbcrypto;

int main() {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);

    LWECiphertext ct;
    std::vector<NativeInteger> LUT{0, 1, 1, 0};

    cc.EvalFunc(ct, LUT);
    return 0;
}
