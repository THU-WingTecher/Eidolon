#pragma once

#include <cstdint>
#include <vector>

struct FactoredIntPoly {
    int64_t scale = 1;
    std::vector<int64_t> linear_roots;
    std::vector<int64_t> remainder;

    std::vector<int64_t> even_in_x2;
    std::vector<int64_t> odd_in_x2;

    [[nodiscard]] bool has_algebraic_factors() const noexcept { return !linear_roots.empty(); }
};

struct FactoredRealPoly {
    double scale = 1.0;
    std::vector<double> linear_roots;
    std::vector<double> remainder;

    std::vector<double> even_in_x2;
    std::vector<double> odd_in_x2;

    [[nodiscard]] bool has_algebraic_factors() const noexcept { return !linear_roots.empty(); }
};

std::vector<int64_t> trim_leading_zeros(const std::vector<int64_t>& coeffs);
std::vector<double> trim_leading_zeros(const std::vector<double>& coeffs);

FactoredIntPoly factor_int_polynomial(const std::vector<int64_t>& coeffs);
FactoredRealPoly factor_real_polynomial(const std::vector<double>& coeffs);
