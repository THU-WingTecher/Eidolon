#include <seal/util/iterator.h>
#include <tuple>
#include <vector>

int main() {
    std::vector<int> v{1, 2, 3};

    using Iter = seal::util::PtrIter<int *>;
    seal::util::IterTuple<Iter, Iter> zipped{std::make_tuple(Iter(v.data()), Iter(v.data()))};

    auto first = *zipped;
    (void)first;
    return 0;
}
