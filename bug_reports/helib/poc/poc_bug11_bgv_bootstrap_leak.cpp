#include <iostream>
#include <helib/helib.h>
#include <helib/binaryArith.h>
#include <helib/intraSlot.h>

int main() {
    long p = 2;
    long m = 4095;
    long r = 1;
    long bits = 500;
    long c = 2;
    std::vector<long> mvec = {7, 5, 9, 13};
    std::vector<long> gens = {2341, 3277, 911};
    std::vector<long> ords = {6, 4, 6};

    helib::Context context = helib::ContextBuilder<helib::BGV>()
                                 .m(m)
                                 .p(p)
                                 .r(r)
                                 .gens(gens)
                                 .ords(ords)
                                 .bits(bits)
                                 .c(c)
                                 .bootstrappable(true)
                                 .mvec(mvec)
                                 .build();

    std::cout << "Security: " << context.securityLevel() << std::endl;
    helib::SecKey secret_key(context);
    secret_key.GenSecKey();
    return 0;
}
