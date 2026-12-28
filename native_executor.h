#pragma once

#include "expression.h"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

enum class NativeOutputFormat {
    DECIMAL_SYMMETRIC,
    HEX_MODULAR
};

class NativeExecutor {
public:
    NativeExecutor();
    ~NativeExecutor();

    std::string execute(int64_t input_x, const std::vector<int64_t>& coeffs, int64_t modulus,
                        NativeOutputFormat format);

    std::string execute(const IntExpression& expr, int64_t modulus, NativeOutputFormat format);

    std::string execute(double input_x, const std::vector<double>& coeffs);

    std::string execute(const RealExpression& expr);

    std::string execute_logical_expression(const std::string& expr);
};
