#pragma once

#include "expression.h"
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

enum class EvaluationStrategy {
    HORNER,
    STANDARD,
    POWER,
    FACTOR
};

class FheImplementation {
public:
    virtual ~FheImplementation() = default;

    virtual void setup() = 0;

    virtual std::string evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs,
                                            EvaluationStrategy strategy) = 0;

    virtual std::string evaluate_polynomial(double input_x, const std::vector<double>& coeffs,
                                            EvaluationStrategy strategy) = 0;

    virtual std::string evaluate_int_expression(const IntExpression& expr, EvaluationStrategy strategy) {
        return evaluate_polynomial(expr.x, expr.coeffs, strategy);
    }

    virtual std::string evaluate_real_expression(const RealExpression& expr, EvaluationStrategy strategy) {
        return evaluate_polynomial(expr.x, expr.coeffs, strategy);
    }

    virtual std::string evaluate_logical_expression(const std::string& expr,
                                                    EvaluationStrategy strategy) = 0;

    virtual std::optional<int64_t> get_plaintext_modulus() const {
        return std::nullopt;
    }
};

class FheExecutor {
public:
    FheExecutor(const std::string& library_name, const std::string& test_mode);
    ~FheExecutor();

    std::string execute(int64_t input_x, const std::vector<int64_t>& coeffs, EvaluationStrategy strategy);
    std::string execute(const IntExpression& expr, EvaluationStrategy strategy);

    std::string execute(double input_x, const std::vector<double>& coeffs, EvaluationStrategy strategy);
    std::string execute(const RealExpression& expr, EvaluationStrategy strategy);

    std::string execute_logical_expression(const std::string& expr, EvaluationStrategy strategy);

    std::optional<int64_t> get_plaintext_modulus() const;

private:
    std::unique_ptr<FheImplementation> implementation;
};

void eidolon_silence_helib_log();
