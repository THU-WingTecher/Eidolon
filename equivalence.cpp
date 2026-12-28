#include "equivalence.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <numeric>

namespace {

uint64_t gcd_u64(int64_t a, int64_t b) {
    uint64_t ua = (a < 0) ? static_cast<uint64_t>(-(a + 1)) + 1ULL : static_cast<uint64_t>(a);
    uint64_t ub = (b < 0) ? static_cast<uint64_t>(-(b + 1)) + 1ULL : static_cast<uint64_t>(b);
    while (ub != 0) {
        uint64_t t = ua % ub;
        ua = ub;
        ub = t;
    }
    return ua;
}

bool divide_by_linear_int(const std::vector<int64_t>& poly, int64_t r, std::vector<int64_t>& quotient) {
    if (poly.size() < 2) return false;
    std::vector<int64_t> q(poly.size() - 1, 0);
    __int128 acc = poly[0];
    if (acc < std::numeric_limits<int64_t>::min() || acc > std::numeric_limits<int64_t>::max()) {
        return false;
    }
    q[0] = static_cast<int64_t>(acc);
    for (size_t i = 1; i + 1 < poly.size(); ++i) {
        acc = acc * static_cast<__int128>(r) + static_cast<__int128>(poly[i]);
        if (acc < std::numeric_limits<int64_t>::min() || acc > std::numeric_limits<int64_t>::max()) {
            return false;
        }
        q[i] = static_cast<int64_t>(acc);
    }
    __int128 rem = acc * static_cast<__int128>(r) + static_cast<__int128>(poly.back());
    if (rem != 0) return false;
    quotient = std::move(q);
    return true;
}

template <typename T>
void build_paterson_stockmeyer(const std::vector<T>& poly,
                               std::vector<T>& even_in_x2,
                               std::vector<T>& odd_in_x2) {
    even_in_x2.clear();
    odd_in_x2.clear();
    if (poly.empty()) {
        even_in_x2.push_back(T(0));
        return;
    }
    const size_t deg = poly.size() - 1;
    for (size_t i = 0; i <= deg; ++i) {
        size_t power = deg - i;
        if (power % 2 == 0) {
            even_in_x2.push_back(poly[i]);
        } else {
            odd_in_x2.push_back(poly[i]);
        }
    }
    even_in_x2 = trim_leading_zeros(even_in_x2);
    if (!odd_in_x2.empty()) {
        odd_in_x2 = trim_leading_zeros(odd_in_x2);
        if (odd_in_x2.size() == 1 && odd_in_x2[0] == T(0)) {
            odd_in_x2.clear();
        }
    }
}

std::vector<int64_t> candidate_integer_roots(int64_t constant_term) {
    std::vector<int64_t> roots;
    if (constant_term == 0) {
        roots.push_back(0);
        return roots;
    }
    uint64_t c = (constant_term < 0)
                     ? static_cast<uint64_t>(-(constant_term + 1)) + 1ULL
                     : static_cast<uint64_t>(constant_term);
    const uint64_t max_scan = std::min<uint64_t>(c, 4096ULL);
    for (uint64_t d = 1; d * d <= c && d <= max_scan; ++d) {
        if (c % d == 0) {
            auto push_signed = [&](uint64_t v) {
                if (v <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                    int64_t sv = static_cast<int64_t>(v);
                    roots.push_back(sv);
                    roots.push_back(-sv);
                }
            };
            push_signed(d);
            if (d != c / d && (c / d) <= 1000000ULL) {
                push_signed(c / d);
            }
        }
    }
    return roots;
}

}

std::vector<int64_t> trim_leading_zeros(const std::vector<int64_t>& coeffs) {
    size_t first_nz = 0;
    while (first_nz + 1 < coeffs.size() && coeffs[first_nz] == 0) {
        ++first_nz;
    }
    if (coeffs.empty()) return {0};
    return std::vector<int64_t>(coeffs.begin() + static_cast<ptrdiff_t>(first_nz), coeffs.end());
}

std::vector<double> trim_leading_zeros(const std::vector<double>& coeffs) {
    size_t first_nz = 0;
    while (first_nz + 1 < coeffs.size() && coeffs[first_nz] == 0.0) {
        ++first_nz;
    }
    if (coeffs.empty()) return {0.0};
    return std::vector<double>(coeffs.begin() + static_cast<ptrdiff_t>(first_nz), coeffs.end());
}

FactoredIntPoly factor_int_polynomial(const std::vector<int64_t>& raw_coeffs) {
    FactoredIntPoly out;
    std::vector<int64_t> poly = trim_leading_zeros(raw_coeffs);
    build_paterson_stockmeyer(poly, out.even_in_x2, out.odd_in_x2);

    out.scale = 1;
    out.remainder = poly;
    if (poly.size() < 3) {
        return out;
    }

    uint64_t content_u64 = 0;
    for (int64_t c : poly) {
        content_u64 = gcd_u64(static_cast<int64_t>(content_u64 <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())
                                                       ? content_u64
                                                       : 0ULL),
                              c);
        if (content_u64 > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            return out;
        }
    }
    int64_t content = 1;
    std::vector<int64_t> reduced = poly;
    if (content_u64 > 1) {
        content = static_cast<int64_t>(content_u64);
        for (int64_t& c : reduced) {
            if (c == std::numeric_limits<int64_t>::min()) {
                c = -static_cast<int64_t>((1ULL << 63) / content_u64);
            } else {
                c /= content;
            }
        }
    }

    if (reduced[0] == 1 || reduced[0] == -1) {
        std::vector<int64_t> cur = reduced;
        std::vector<int64_t> roots;
        if (cur[0] == -1) {
            if (std::any_of(cur.begin(), cur.end(),
                            [](int64_t v) { return v == std::numeric_limits<int64_t>::min(); })) {
                return out;
            }
            content = -content;
            for (int64_t& c : cur) c = -c;
        }
        bool progress = true;
        while (progress && cur.size() >= 3) {
            progress = false;
            for (int64_t r : candidate_integer_roots(cur.back())) {
                std::vector<int64_t> q;
                if (divide_by_linear_int(cur, r, q)) {
                    roots.push_back(r);
                    cur = std::move(q);
                    progress = true;
                    break;
                }
            }
        }
        if (!roots.empty() && cur.size() == 2 && cur[0] == 1 &&
            cur[1] != std::numeric_limits<int64_t>::min()) {
            roots.push_back(-cur[1]);
            cur = {1};
        }
        if (!roots.empty()) {
            out.scale = content;
            out.linear_roots = std::move(roots);
            out.remainder = std::move(cur);
            return out;
        }
    }

    return out;
}

FactoredRealPoly factor_real_polynomial(const std::vector<double>& raw_coeffs) {
    FactoredRealPoly out;
    std::vector<double> poly = trim_leading_zeros(raw_coeffs);
    build_paterson_stockmeyer(poly, out.even_in_x2, out.odd_in_x2);

    out.scale = 1.0;
    out.remainder = poly;
    if (poly.size() < 3) {
        return out;
    }
    for (double c : poly) {
        if (!std::isfinite(c)) return out;
    }

    auto try_factor_quadratic = [](double a, double b, double c,
                                   double& r1, double& r2) -> bool {
        if (std::abs(a) < 1e-12) return false;
        double disc = b * b - 4.0 * a * c;
        if (!std::isfinite(disc) || disc < -1e-9) return false;
        if (disc < 0.0) disc = 0.0;
        double s = std::sqrt(disc);
        r1 = (-b + s) / (2.0 * a);
        r2 = (-b - s) / (2.0 * a);
        return std::isfinite(r1) && std::isfinite(r2) &&
               std::abs(r1) <= 1e4 && std::abs(r2) <= 1e4;
    };

    if (poly.size() == 3) {
        double r1 = 0.0, r2 = 0.0;
        if (try_factor_quadratic(poly[0], poly[1], poly[2], r1, r2)) {
            out.scale = poly[0];
            out.linear_roots = {r1, r2};
            out.remainder = {1.0};
        }
        return out;
    }

    if (poly.size() == 4 && std::abs(poly[0]) >= 1e-12) {
        double lead = poly[0];
        std::vector<double> monic(4);
        for (size_t i = 0; i < 4; ++i) monic[i] = poly[i] / lead;
        for (int r = -16; r <= 16; ++r) {
            double rv = static_cast<double>(r);
            double val = ((monic[0] * rv + monic[1]) * rv + monic[2]) * rv + monic[3];
            if (std::abs(val) < 1e-9) {
                double q0 = monic[0];
                double q1 = q0 * rv + monic[1];
                double q2 = q1 * rv + monic[2];
                out.scale = lead;
                out.linear_roots = {rv};
                double r1 = 0.0, r2 = 0.0;
                if (try_factor_quadratic(q0, q1, q2, r1, r2)) {
                    out.linear_roots.push_back(r1);
                    out.linear_roots.push_back(r2);
                    out.remainder = {1.0};
                } else {
                    out.remainder = {q0, q1, q2};
                }
                return out;
            }
        }
    }

    return out;
}
