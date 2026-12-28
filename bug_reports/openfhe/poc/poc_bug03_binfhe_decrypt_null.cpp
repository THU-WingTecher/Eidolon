#include "binfhecontext.h"

using namespace lbcrypto;

int main() {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);

    LWEPrivateKey sk;
    LWECiphertext ct;
    LWEPlaintext m = 0;

    cc.Decrypt(sk, ct, &m);
    return 0;
}
