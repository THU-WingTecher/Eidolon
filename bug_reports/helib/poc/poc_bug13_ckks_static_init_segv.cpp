#include <helib/helib.h>

using namespace helib;

Context context = ContextBuilder<CKKS>()
                      .m(1024)
                      .precision(20)
                      .scale(4)
                      .bits(150)
                      .c(2)
                      .build();

int main() {
    return 0;
}
