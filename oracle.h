#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

enum class OracleStatus {
    Valid,
    Inconclusive,
    NoiseOverflow = Inconclusive,
    CandidateMismatch
};

struct [[nodiscard]] OracleVerdict {
    OracleStatus status = OracleStatus::Inconclusive;
    std::string reason;
};

namespace eidolon_oracle {

inline bool starts_with(const std::string& str, const std::string& prefix) {
    return str.rfind(prefix, 0) == 0;
}

inline OracleVerdict evaluate_int_oracle(
    const std::map<std::string, std::string>& results,
    std::optional<double> min_noise_budget) {
    constexpr size_t MAX_REASONABLE_RESULT_LENGTH = 30;
    auto native_it = results.find("Native");
    if (native_it == results.end() || starts_with(native_it->second, "ERROR_")) {
        return {OracleStatus::Inconclusive, "native_error"};
    }
    const std::string& native_result = native_it->second;

    std::vector<std::pair<std::string, std::string>> fhe_results;
    bool any_error = false;
    for (const auto& kv : results) {
        if (kv.first == "Native") continue;
        if (starts_with(kv.second, "ERROR_") || kv.second.size() > MAX_REASONABLE_RESULT_LENGTH) {
            any_error = true;
        } else {
            fhe_results.push_back(kv);
        }
    }

    if (fhe_results.empty()) {
        return {OracleStatus::Inconclusive, "all_fhe_failed"};
    }

    size_t matching_native = 0;
    for (const auto& kv : fhe_results) {
        if (kv.second == native_result) ++matching_native;
    }

    if (!any_error && matching_native == fhe_results.size()) {
        return {OracleStatus::Valid, "all_match_native"};
    }

    if (min_noise_budget.has_value() && *min_noise_budget <= 0.0) {
        return {OracleStatus::Inconclusive, "noise_budget_exhausted"};
    }

    if (matching_native == fhe_results.size()) {
        return {OracleStatus::Inconclusive, "partial_strategy_exception"};
    }

    return {OracleStatus::CandidateMismatch, "int_strategy_mismatch"};
}

inline bool is_deterministic_int_mismatch(
    const std::map<std::string, std::string>& run1,
    const std::map<std::string, std::string>& run2) {
    auto n1 = run1.find("Native");
    auto n2 = run2.find("Native");
    if (n1 == run1.end() || n2 == run2.end() || n1->second != n2->second) {
        return false;
    }
    const std::string& native_val = n1->second;

    for (const auto& kv : run1) {
        if (kv.first == "Native" || starts_with(kv.second, "ERROR_")) continue;
        if (kv.second == native_val) continue;
        auto it2 = run2.find(kv.first);
        if (it2 == run2.end() || starts_with(it2->second, "ERROR_")) continue;
        if (it2->second == kv.second) {
            return true;
        }
    }
    return false;
}

inline OracleVerdict evaluate_real_oracle(
    const std::map<std::string, std::string>& results,
    double tolerance,
    std::optional<double> min_noise_budget) {
    auto native_it = results.find("Native");
    if (native_it == results.end() || starts_with(native_it->second, "ERROR_")) {
        return {OracleStatus::Inconclusive, "native_error"};
    }
    double native_val = 0.0;
    try {
        native_val = std::stod(native_it->second);
    } catch (const std::exception&) {
        return {OracleStatus::Inconclusive, "native_parse_error"};
    }
    if (!std::isfinite(native_val)) {
        return {OracleStatus::Inconclusive, "native_non_finite"};
    }

    const double effective_tol = std::max(tolerance, 1e-3 * std::abs(native_val));

    std::vector<std::pair<std::string, double>> fhe_results;
    bool any_error = false;
    for (const auto& kv : results) {
        if (kv.first == "Native") continue;
        if (starts_with(kv.second, "ERROR_")) {
            any_error = true;
            continue;
        }
        try {
            double v = std::stod(kv.second);
            if (std::isfinite(v)) {
                fhe_results.push_back({kv.first, v});
            } else {
                any_error = true;
            }
        } catch (const std::exception&) {
            any_error = true;
        }
    }

    if (fhe_results.empty()) {
        return {OracleStatus::Inconclusive, "all_fhe_failed"};
    }

    size_t matching_native = 0;
    for (const auto& kv : fhe_results) {
        if (std::abs(kv.second - native_val) <= effective_tol) ++matching_native;
    }

    if (!any_error && matching_native == fhe_results.size()) {
        return {OracleStatus::Valid, "all_match_native"};
    }

    if (min_noise_budget.has_value() && *min_noise_budget <= 0.0) {
        return {OracleStatus::Inconclusive, "noise_budget_exhausted"};
    }

    if (matching_native == fhe_results.size()) {
        return {OracleStatus::Inconclusive, "partial_strategy_exception"};
    }

    return {OracleStatus::CandidateMismatch, "real_strategy_mismatch"};
}

inline bool is_deterministic_real_mismatch(
    const std::map<std::string, std::string>& run1,
    const std::map<std::string, std::string>& run2,
    double tolerance) {
    auto n1 = run1.find("Native");
    auto n2 = run2.find("Native");
    if (n1 == run1.end() || n2 == run2.end() || n1->second != n2->second) return false;
    double native_val = 0.0;
    try {
        native_val = std::stod(n1->second);
    } catch (const std::exception&) {
        return false;
    }
    if (!std::isfinite(native_val)) return false;
    const double effective_tol = std::max(tolerance, 1e-3 * std::abs(native_val));

    for (const auto& kv : run1) {
        if (kv.first == "Native" || starts_with(kv.second, "ERROR_")) continue;
        auto it2 = run2.find(kv.first);
        if (it2 == run2.end() || starts_with(it2->second, "ERROR_")) continue;
        try {
            double v1 = std::stod(kv.second);
            double v2 = std::stod(it2->second);
            if (!std::isfinite(v1) || !std::isfinite(v2)) continue;
            if (std::abs(v1 - native_val) <= effective_tol) continue;
            if (std::abs(v2 - native_val) <= effective_tol) continue;
            double repeat_tol = std::max(tolerance, 0.05 * std::abs(v1));
            if (std::abs(v1 - v2) <= repeat_tol) {
                return true;
            }
        } catch (const std::exception&) {}
    }
    return false;
}

inline OracleVerdict evaluate_bool_oracle(const std::map<std::string, std::string>& results) {
    auto native_it = results.find("Native");
    if (native_it == results.end() || starts_with(native_it->second, "ERROR_")) {
        return {OracleStatus::Inconclusive, "native_error"};
    }
    const std::string& ground_truth = native_it->second;
    size_t fhe_count = 0;
    bool any_error = false;
    bool any_mismatch = false;
    for (const auto& kv : results) {
        if (kv.first == "Native") continue;
        ++fhe_count;
        if (starts_with(kv.second, "ERROR_")) {
            any_error = true;
        } else if (kv.second != ground_truth) {
            any_mismatch = true;
        }
    }
    if (fhe_count == 0) return {OracleStatus::Inconclusive, "all_fhe_failed"};
    if (!any_error && !any_mismatch) return {OracleStatus::Valid, "all_match_native"};
    if (any_mismatch) return {OracleStatus::CandidateMismatch, "bool_strategy_mismatch"};
    return {OracleStatus::Inconclusive, "bool_eval_error"};
}

inline bool is_deterministic_bool_mismatch(
    const std::map<std::string, std::string>& run1,
    const std::map<std::string, std::string>& run2) {
    return is_deterministic_int_mismatch(run1, run2);
}

}
