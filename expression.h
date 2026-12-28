#pragma once

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <random>
#include <sstream>
#include <string>
#include <vector>

enum class BivariateOp : uint8_t {
    None = 0,
    AddY = 1,
    MulY = 2
};

enum class BinFhePostOp : uint8_t {
    None = 0,
    Sign = 1,
    Floor = 2,
    Func = 3,
    Decomp = 4
};

struct IntExpression {
    int64_t x = 0;
    int64_t y = 0;
    BivariateOp y_op = BivariateOp::None;
    int32_t rot_steps = 0;
    std::vector<int64_t> coeffs;
};

struct RealExpression {
    double x = 0.0;
    double y = 0.0;
    BivariateOp y_op = BivariateOp::None;
    int32_t rot_steps = 0;
    std::vector<double> coeffs;
};

struct BoolExpression {
    std::string tree;
    BinFhePostOp post_op = BinFhePostOp::None;
    uint8_t post_val = 0;
};

namespace eidolon_expr {

constexpr uint32_t MAGIC_INT = 0x45494449u;
constexpr uint32_t MAGIC_REAL = 0x45494452u;
constexpr uint32_t MAGIC_BOOL = 0x45494442u;
constexpr size_t MAX_COEFFS = 16;

inline int32_t clamp_rot_steps(int32_t r) {
    uint32_t u = (r < 0) ? (0u - static_cast<uint32_t>(r)) : static_cast<uint32_t>(r);
    return static_cast<int32_t>(u % 4u);
}

inline std::string binfhe_post_op_name(BinFhePostOp op) {
    switch (op) {
        case BinFhePostOp::Sign:   return "SIGN";
        case BinFhePostOp::Floor:  return "FLOOR";
        case BinFhePostOp::Func:   return "FUNC";
        case BinFhePostOp::Decomp: return "DECOMP";
        case BinFhePostOp::None:
        default:                   return "NONE";
    }
}

inline std::string format_bool_expression(const BoolExpression& be) {
    if (be.post_op == BinFhePostOp::None) {
        return be.tree;
    }
    std::ostringstream oss;
    oss << be.tree << " | " << binfhe_post_op_name(be.post_op) << "(" << static_cast<int>(be.post_val) << ")";
    return oss.str();
}

inline bool parse_formatted_bool_expression(const std::string& full, BoolExpression& out) {
    out.post_op = BinFhePostOp::None;
    out.post_val = 0;
    size_t bar = full.find('|');
    if (bar == std::string::npos) {
        out.tree = full;
        return !out.tree.empty();
    }
    out.tree = full.substr(0, bar);
    while (!out.tree.empty() && std::isspace(static_cast<unsigned char>(out.tree.back()))) {
        out.tree.pop_back();
    }
    std::string tail = full.substr(bar + 1);
    size_t pos = 0;
    while (pos < tail.size() && std::isspace(static_cast<unsigned char>(tail[pos]))) ++pos;
    tail = tail.substr(pos);

    size_t lp = tail.find('(');
    size_t rp = tail.find(')');
    if (lp == std::string::npos || rp == std::string::npos || rp <= lp + 1) {
        return false;
    }
    std::string name = tail.substr(0, lp);
    if (name != "SIGN" && name != "FLOOR" && name != "FUNC" && name != "DECOMP") {
        return false;
    }
    for (size_t i = rp + 1; i < tail.size(); ++i) {
        if (!std::isspace(static_cast<unsigned char>(tail[i]))) {
            return false;
        }
    }
    std::string num_str = tail.substr(lp + 1, rp - lp - 1);
    if (num_str.empty()) return false;
    size_t idx = 0;
    if (num_str[0] == '+' || num_str[0] == '-') idx = 1;
    if (idx == num_str.size()) return false;
    for (size_t i = idx; i < num_str.size(); ++i) {
        if (!std::isdigit(static_cast<unsigned char>(num_str[i]))) {
            return false;
        }
    }
    int v = 0;
    try {
        v = std::stoi(num_str);
    } catch (const std::exception&) {
        return false;
    }
    out.post_val = static_cast<uint8_t>(v & 0xFF);
    if (name == "SIGN") out.post_op = BinFhePostOp::Sign;
    else if (name == "FLOOR") out.post_op = BinFhePostOp::Floor;
    else if (name == "FUNC") out.post_op = BinFhePostOp::Func;
    else if (name == "DECOMP") out.post_op = BinFhePostOp::Decomp;
    return !out.tree.empty();
}

inline std::string build_deterministic_bool_tree(int depth, std::mt19937& rng) {
    if (depth <= 0) return (rng() % 2 == 0) ? "1" : "0";
    if (depth > 1 && (rng() % 5 == 0)) {
        return "(NOT " + build_deterministic_bool_tree(depth - 1, rng) + ")";
    }
    std::string left = build_deterministic_bool_tree(depth - 1, rng);
    std::string right = build_deterministic_bool_tree(depth - 1, rng);
    static const char* kOps[6] = {"AND", "OR", "NAND", "NOR", "XOR", "XNOR"};
    return "(" + left + " " + kOps[rng() % 6] + " " + right + ")";
}

inline bool parse_int_expression(const uint8_t* data, size_t size, IntExpression& out) {
    if (!data || size < 12) return false;
    uint32_t maybe_magic = 0;
    std::memcpy(&maybe_magic, data, sizeof(uint32_t));
    if (maybe_magic == MAGIC_INT && size >= 28) {
        int64_t x = 0, y = 0;
        uint8_t y_op_raw = 0;
        int8_t rot_raw = 0;
        uint32_t count = 0;
        std::memcpy(&x, data + 4, sizeof(int64_t));
        std::memcpy(&y, data + 12, sizeof(int64_t));
        y_op_raw = data[20];
        rot_raw = static_cast<int8_t>(data[21]);
        std::memcpy(&count, data + 24, sizeof(uint32_t));
        if (count == 0 || count > MAX_COEFFS) return false;
        if (size != 28 + static_cast<size_t>(count) * sizeof(int32_t)) return false;
        std::vector<int32_t> ci(count);
        std::memcpy(ci.data(), data + 28, static_cast<size_t>(count) * sizeof(int32_t));
        out.x = x;
        out.y = y;
        out.y_op = (y_op_raw <= 2) ? static_cast<BivariateOp>(y_op_raw) : BivariateOp::None;
        out.rot_steps = clamp_rot_steps(static_cast<int32_t>(rot_raw));
        out.coeffs.assign(ci.begin(), ci.end());
        return true;
    }

    uint64_t x_u64 = 0;
    uint32_t count = 0;
    std::memcpy(&x_u64, data, sizeof(uint64_t));
    std::memcpy(&count, data + sizeof(uint64_t), sizeof(uint32_t));
    if (count == 0 || count > MAX_COEFFS) return false;
    if (size != 12 + static_cast<size_t>(count) * sizeof(int32_t)) return false;
    std::vector<int32_t> ci(count);
    std::memcpy(ci.data(), data + 12, static_cast<size_t>(count) * sizeof(int32_t));
    out.x = static_cast<int64_t>(x_u64);
    out.y = 0;
    out.y_op = BivariateOp::None;
    out.rot_steps = 0;
    out.coeffs.assign(ci.begin(), ci.end());
    return true;
}

inline size_t encode_int_expression(uint8_t* data, size_t maxSize, const IntExpression& expr) {
    if (!data || expr.coeffs.empty() || expr.coeffs.size() > MAX_COEFFS) return 0;
    const uint32_t count = static_cast<uint32_t>(expr.coeffs.size());
    std::vector<int32_t> ci(count);
    for (uint32_t i = 0; i < count; ++i) {
        ci[i] = static_cast<int32_t>(std::clamp<int64_t>(expr.coeffs[i], -1000000, 1000000));
    }
    if (expr.y_op == BivariateOp::None && expr.rot_steps == 0) {
        size_t req = 12 + static_cast<size_t>(count) * sizeof(int32_t);
        if (req > maxSize) return 0;
        uint64_t xu = static_cast<uint64_t>(expr.x);
        std::memcpy(data, &xu, sizeof(uint64_t));
        std::memcpy(data + 8, &count, sizeof(uint32_t));
        std::memcpy(data + 12, ci.data(), static_cast<size_t>(count) * sizeof(int32_t));
        return req;
    }
    size_t req = 28 + static_cast<size_t>(count) * sizeof(int32_t);
    if (req > maxSize) return 0;
    uint32_t magic = MAGIC_INT;
    uint8_t y_op_raw = static_cast<uint8_t>(expr.y_op);
    int8_t rot_raw = static_cast<int8_t>(clamp_rot_steps(expr.rot_steps));
    uint16_t reserved = 0;
    std::memcpy(data, &magic, sizeof(uint32_t));
    std::memcpy(data + 4, &expr.x, sizeof(int64_t));
    std::memcpy(data + 12, &expr.y, sizeof(int64_t));
    data[20] = y_op_raw;
    data[21] = static_cast<uint8_t>(rot_raw);
    std::memcpy(data + 22, &reserved, sizeof(uint16_t));
    std::memcpy(data + 24, &count, sizeof(uint32_t));
    std::memcpy(data + 28, ci.data(), static_cast<size_t>(count) * sizeof(int32_t));
    return req;
}

inline bool parse_real_expression(const uint8_t* data, size_t size, RealExpression& out) {
    if (!data || size < 12) return false;
    uint32_t maybe_magic = 0;
    std::memcpy(&maybe_magic, data, sizeof(uint32_t));
    if (maybe_magic == MAGIC_REAL && size >= 28) {
        double x = 0.0, y = 0.0;
        uint8_t y_op_raw = 0;
        int8_t rot_raw = 0;
        uint32_t count = 0;
        std::memcpy(&x, data + 4, sizeof(double));
        std::memcpy(&y, data + 12, sizeof(double));
        y_op_raw = data[20];
        rot_raw = static_cast<int8_t>(data[21]);
        std::memcpy(&count, data + 24, sizeof(uint32_t));
        if (count == 0 || count > MAX_COEFFS) return false;
        if (size != 28 + static_cast<size_t>(count) * sizeof(double)) return false;
        out.x = x;
        out.y = y;
        out.y_op = (y_op_raw <= 2) ? static_cast<BivariateOp>(y_op_raw) : BivariateOp::None;
        out.rot_steps = clamp_rot_steps(static_cast<int32_t>(rot_raw));
        out.coeffs.resize(count);
        std::memcpy(out.coeffs.data(), data + 28, static_cast<size_t>(count) * sizeof(double));
        return true;
    }

    double x = 0.0;
    uint32_t count = 0;
    std::memcpy(&x, data, sizeof(double));
    std::memcpy(&count, data + sizeof(double), sizeof(uint32_t));
    if (count == 0 || count > MAX_COEFFS) return false;
    if (size != 12 + static_cast<size_t>(count) * sizeof(double)) return false;
    out.x = x;
    out.y = 0.0;
    out.y_op = BivariateOp::None;
    out.rot_steps = 0;
    out.coeffs.resize(count);
    std::memcpy(out.coeffs.data(), data + 12, static_cast<size_t>(count) * sizeof(double));
    return true;
}

inline size_t encode_real_expression(uint8_t* data, size_t maxSize, const RealExpression& expr) {
    if (!data || expr.coeffs.empty() || expr.coeffs.size() > MAX_COEFFS) return 0;
    const uint32_t count = static_cast<uint32_t>(expr.coeffs.size());
    if (expr.y_op == BivariateOp::None && expr.rot_steps == 0) {
        size_t req = 12 + static_cast<size_t>(count) * sizeof(double);
        if (req > maxSize) return 0;
        std::memcpy(data, &expr.x, sizeof(double));
        std::memcpy(data + 8, &count, sizeof(uint32_t));
        std::memcpy(data + 12, expr.coeffs.data(), static_cast<size_t>(count) * sizeof(double));
        return req;
    }
    size_t req = 28 + static_cast<size_t>(count) * sizeof(double);
    if (req > maxSize) return 0;
    uint32_t magic = MAGIC_REAL;
    uint8_t y_op_raw = static_cast<uint8_t>(expr.y_op);
    int8_t rot_raw = static_cast<int8_t>(clamp_rot_steps(expr.rot_steps));
    uint16_t reserved = 0;
    std::memcpy(data, &magic, sizeof(uint32_t));
    std::memcpy(data + 4, &expr.x, sizeof(double));
    std::memcpy(data + 12, &expr.y, sizeof(double));
    data[20] = y_op_raw;
    data[21] = static_cast<uint8_t>(rot_raw);
    std::memcpy(data + 22, &reserved, sizeof(uint16_t));
    std::memcpy(data + 24, &count, sizeof(uint32_t));
    std::memcpy(data + 28, expr.coeffs.data(), static_cast<size_t>(count) * sizeof(double));
    return req;
}

inline bool parse_bool_expression(const uint8_t* data, size_t size, BoolExpression& out) {
    if (!data || size < 4) return false;
    uint32_t maybe_magic = 0;
    std::memcpy(&maybe_magic, data, sizeof(uint32_t));
    if (maybe_magic == MAGIC_BOOL && size >= 8) {
        uint8_t post_op_raw = data[4];
        uint8_t post_val = data[5];
        uint16_t len = 0;
        std::memcpy(&len, data + 6, sizeof(uint16_t));
        if (len == 0 || len > 1024 || size != 8 + static_cast<size_t>(len)) return false;
        out.post_op = (post_op_raw <= 4) ? static_cast<BinFhePostOp>(post_op_raw) : BinFhePostOp::None;
        out.post_val = post_val;
        out.tree.assign(reinterpret_cast<const char*>(data + 8), len);
        if (out.tree.find('|') != std::string::npos) return false;
        return true;
    }

    int32_t depth = 1;
    std::memcpy(&depth, data, sizeof(int32_t));
    uint32_t seed_hash = static_cast<uint32_t>(depth) * 2654435761u;
    for (size_t i = 4; i < size && i < 16; ++i) {
        seed_hash = (seed_hash * 16777619u) ^ data[i];
    }
    depth = std::clamp(depth, 1, 4);
    std::mt19937 rng(seed_hash);
    out.tree = build_deterministic_bool_tree(depth, rng);
    out.post_op = BinFhePostOp::None;
    out.post_val = 0;
    return true;
}

inline size_t encode_bool_expression(uint8_t* data, size_t maxSize, const BoolExpression& expr) {
    if (!data || expr.tree.empty() || expr.tree.size() > 1024) return 0;
    const uint16_t len = static_cast<uint16_t>(expr.tree.size());
    const size_t req = 8 + static_cast<size_t>(len);
    if (req > maxSize) return 0;
    uint32_t magic = MAGIC_BOOL;
    std::memcpy(data, &magic, sizeof(uint32_t));
    data[4] = static_cast<uint8_t>(expr.post_op);
    data[5] = expr.post_val;
    std::memcpy(data + 6, &len, sizeof(uint16_t));
    std::memcpy(data + 8, expr.tree.data(), len);
    return req;
}

}
