#include "native_executor.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <iostream>
#include <sstream>
#include <stack>
#include <string>
#include <vector>

NativeExecutor::NativeExecutor() {
    std::cout << "[NativeExecutor] Created. Mode: Polynomial Evaluation." << std::endl;
}

NativeExecutor::~NativeExecutor() = default;

namespace {

int64_t true_mod(int64_t a, int64_t b) {
    int64_t r = a % b;
    return r < 0 ? r + b : r;
}

std::string format_int_mod(int64_t result, int64_t p, NativeOutputFormat format) {
    result = true_mod(result, p);
    switch (format) {
        case NativeOutputFormat::DECIMAL_SYMMETRIC: {
            const int64_t p_half = p / 2;
            if (result > p_half) {
                result -= p;
            }
            return std::to_string(result);
        }
        case NativeOutputFormat::HEX_MODULAR: {
            if (result == 0) return "0";
            std::ostringstream oss;
            oss << "0x" << std::hex << std::uppercase << result;
            return oss.str();
        }
    }
    return "ERROR_UNKNOWN_NATIVE_FORMAT";
}

std::string eval_bool_tree_only(const std::string& expr) {
    if (expr.empty()) return "0";
    try {
        std::stack<int> ope;
        std::stack<std::string> sym;

        for (std::string::size_type i = 0; i < expr.size(); i++) {
            char currentChar = expr[i];

            if (isspace(static_cast<unsigned char>(currentChar)) || currentChar == '(') {
                continue;
            } else if (currentChar == '0' || currentChar == '1') {
                ope.push(currentChar - '0');
            } else if (expr.substr(i, 3) == "AND") {
                sym.push("&"); i += 2;
            } else if (expr.substr(i, 2) == "OR") {
                sym.push("|"); i += 1;
            } else if (expr.substr(i, 4) == "NAND") {
                sym.push("!"); sym.push("&"); i += 3;
            } else if (expr.substr(i, 3) == "NOR") {
                sym.push("!"); sym.push("|"); i += 2;
            } else if (expr.substr(i, 4) == "XNOR") {
                sym.push("="); i += 3;
            } else if (expr.substr(i, 3) == "XOR") {
                sym.push("^"); i += 2;
            } else if (expr.substr(i, 3) == "NOT") {
                sym.push("~"); i += 2;
            } else if (currentChar == ')') {
                if (sym.empty()) return "ERROR_NATIVE_PARSER_NO_OPERATOR";
                std::string sy = sym.top(); sym.pop();

                if (sy == "~") {
                    if (ope.empty()) return "ERROR_NATIVE_PARSER_NO_OPERAND_UNARY";
                    int ct = ope.top(); ope.pop();
                    ope.push(!ct);
                } else {
                    if (ope.size() < 2) return "ERROR_NATIVE_PARSER_NO_OPERAND_BINARY";
                    int ct2 = ope.top(); ope.pop();
                    int ct1 = ope.top(); ope.pop();

                    int val = 0;
                    if (sy == "|") val = (ct1 || ct2);
                    else if (sy == "&") val = (ct1 && ct2);
                    else if (sy == "^") val = (ct1 != ct2);
                    else if (sy == "=") val = (ct1 == ct2);
                    else return "ERROR_NATIVE_PARSER_UNKNOWN_OPERATOR";

                    if (!sym.empty() && sym.top() == "!") {
                        sym.pop();
                        val = !val;
                    }
                    ope.push(val);
                }
            }
        }

        if (ope.size() != 1) return "ERROR_NATIVE_PARSER_FINAL_STACK_SIZE_NOT_ONE";
        return std::to_string(ope.top());
    } catch (const std::exception& e) {
        return std::string("ERROR_NATIVE_LOGIC_EXCEPTION: ") + e.what();
    }
}

}

std::string NativeExecutor::execute(int64_t input_x, const std::vector<int64_t>& coeffs,
                                    int64_t modulus, NativeOutputFormat format) {
    IntExpression expr;
    expr.x = input_x;
    expr.coeffs = coeffs;
    return execute(expr, modulus, format);
}

std::string NativeExecutor::execute(const IntExpression& expr, int64_t modulus,
                                    NativeOutputFormat format) {
    if (expr.coeffs.empty()) return "0";
    const int64_t p = modulus;
    if (p <= 0) return "ERROR_INVALID_MODULUS";

    const __int128_t x_mod = true_mod(expr.x, p);
    int64_t result = true_mod(expr.coeffs[0], p);
    for (size_t i = 1; i < expr.coeffs.size(); ++i) {
        __int128_t temp_result = static_cast<__int128_t>(result) * x_mod + true_mod(expr.coeffs[i], p);
        result = static_cast<int64_t>(temp_result % p);
        if (result < 0) result += p;
    }

    if (expr.y_op == BivariateOp::AddY) {
        __int128_t tmp = static_cast<__int128_t>(result) + true_mod(expr.y, p);
        result = static_cast<int64_t>(tmp % p);
    } else if (expr.y_op == BivariateOp::MulY) {
        __int128_t tmp = static_cast<__int128_t>(result) * true_mod(expr.y, p);
        result = static_cast<int64_t>(tmp % p);
    }

    return format_int_mod(result, p, format);
}

std::string NativeExecutor::execute(double input_x, const std::vector<double>& coeffs) {
    RealExpression expr;
    expr.x = input_x;
    expr.coeffs = coeffs;
    return execute(expr);
}

std::string NativeExecutor::execute(const RealExpression& expr) {
    if (expr.coeffs.empty()) return std::to_string(0.0);

    double result = expr.coeffs[0];
    for (size_t i = 1; i < expr.coeffs.size(); ++i) {
        result = result * expr.x + expr.coeffs[i];
    }
    if (expr.y_op == BivariateOp::AddY) {
        result += expr.y;
    } else if (expr.y_op == BivariateOp::MulY) {
        result *= expr.y;
    }
    return std::to_string(result);
}

std::string NativeExecutor::execute_logical_expression(const std::string& expr) {
    if (expr.empty()) return "0";
    BoolExpression parsed;
    if (!eidolon_expr::parse_formatted_bool_expression(expr, parsed)) {
        return "ERROR_NATIVE_BOOL_PARSE";
    }
    std::string bit_str = eval_bool_tree_only(parsed.tree);
    if (bit_str.rfind("ERROR_", 0) == 0) {
        return bit_str;
    }
    int bit = (bit_str == "1") ? 1 : 0;

    switch (parsed.post_op) {
        case BinFhePostOp::None:
            return std::to_string(bit);
        case BinFhePostOp::Sign: {
            constexpr int p = 256;
            int m = ((static_cast<int>(parsed.post_val) & ~1) | bit) % p;
            return std::to_string(m >= (p / 2) ? 1 : 0);
        }
        case BinFhePostOp::Floor: {
            constexpr int p = 8;
            int m = ((static_cast<int>(parsed.post_val) & ~1) | bit) % p;
            return std::to_string(m >> 1);
        }
        case BinFhePostOp::Func: {
            constexpr int p = 4;
            int m = ((static_cast<int>(parsed.post_val) & ~1) | bit) % p;
            return std::to_string((m * m * m) % p);
        }
        case BinFhePostOp::Decomp: {
            constexpr int P = 256;
            int m = ((static_cast<int>(parsed.post_val) & ~1) | bit) % P;
            return std::to_string(m);
        }
    }
    return std::to_string(bit);
}
