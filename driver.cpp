#include "driver.h"
#include "api_fuzz.h"
#include "expression.h"
#include "feedback.h"
#include "fhe_executor.h"
#include "mwe_generator.h"
#include "native_executor.h"
#include "oracle.h"

#include <algorithm>
#include <cassert>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

static std::tm localtime_safe(std::time_t t) {
    std::tm tm{};
#if defined(_WIN32)
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    return tm;
}

static bool is_reexec_dedup_enabled() {
    const char* env = std::getenv("EIDOLON_REEXEC_DEDUP");
    if (!env) return true;
    return std::string(env) != "0";
}

static void check_sic_limit_and_exit_if_needed() {
    auto& fb = FeedbackContext::getInstance();
    if (fb.isSICLimitReached()) {
        fb.writeStatsIfConfigured();
        std::cout << "[Eidolon] Reached SIC_LIMIT=" << fb.getSICLimit()
                  << " (SIC=" << fb.getSIC() << ", VIC=" << fb.getVIC() << "). Exiting.\n"
                  << std::flush;
        std::cerr.flush();
        std::_Exit(0);
    }
}

class TestCaseGuard {
public:
    TestCaseGuard(FeedbackContext& fb, const uint8_t* data, size_t size)
        : fb_(fb), data_(data), size_(size), finished_(false) {
        fb_.beginTestCase();
    }
    ~TestCaseGuard() {
        if (!finished_) {
            fb_.endTestCase(false, data_, size_);
        }
    }
    void release() { finished_ = true; }
private:
    FeedbackContext& fb_;
    const uint8_t* data_;
    size_t size_;
    bool finished_;
};

static std::string sanitize_log_token(const std::string& s) {
    std::string out;
    for (char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    return out.empty() ? "unknown" : out;
}

static std::string resolve_crash_log_path(const std::string& library, const std::string& mode) {
    const char* dir_env = std::getenv("EIDOLON_CRASH_DIR");
    if (!dir_env || !*dir_env) {
        dir_env = std::getenv("EIDOLON_MWE_DIR");
    }
    std::filesystem::path dir = (dir_env && *dir_env) ? std::filesystem::path(dir_env) : std::filesystem::path(".");
    if (dir != ".") {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
    }
    return (dir / ("crashes_" + sanitize_log_token(library) + "_" + sanitize_log_token(mode) + ".log")).string();
}

static void LogCrashCase(
    const std::string& library,
    const std::string& mode,
    const std::string& test_type,
    const IntExpression& expr,
    int64_t plaintext_modulus,
    const std::map<std::string, std::string>& results)
{
    try {
        std::string mwe_path = eidolon_mwe::generate_int_mwe(library, mode, expr, plaintext_modulus, results);

        std::string log_filename = resolve_crash_log_path(library, mode);

        std::ofstream log_file(log_filename, std::ios_base::app);
        if (!log_file.is_open()) {
            std::cerr << "!!! CRITICAL: Failed to open crash log file: " << log_filename << std::endl;
            return;
        }

        std::time_t t = std::time(nullptr);
        std::tm tm = localtime_safe(t);
        log_file << "==========================================================\n";
        log_file << "CRASH DETECTED at " << std::put_time(&tm, "%Y-%m-%d %H:%M:%S") << "\n";
        log_file << "----------------------------------------------------------\n";
        log_file << "Test Info:\n";
        log_file << "  Library: " << library << "\n";
        log_file << "  Mode:    " << mode << "\n";
        log_file << "  Type:    " << test_type << "\n";
        if (!mwe_path.empty()) log_file << "  MWE:     " << mwe_path << "\n";
        log_file << "----------------------------------------------------------\n";

        log_file << "Parsed Input:\n";
        log_file << "  x = " << expr.x << ", y = " << expr.y
                 << ", y_op = " << static_cast<int>(expr.y_op)
                 << ", rot = " << expr.rot_steps << "\n";
        log_file << "  coeffs = { ";
        for (size_t i = 0; i < expr.coeffs.size(); ++i) {
            log_file << expr.coeffs[i] << (i == expr.coeffs.size() - 1 ? "" : ", ");
        }
        log_file << " }\n";

        log_file << "----------------------------------------------------------\n";
        log_file << "Results:\n";
        for (const auto& pair : results) {
            log_file << "  - " << std::setw(10) << std::left << (pair.first + ":") << pair.second << "\n";
        }
        log_file << "==========================================================\n\n";

        log_file.close();
        std::cerr << "!!! Inconsistency detected! Details logged to " << log_filename << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "[Driver] Warning: failed to log crash case: " << e.what() << std::endl;
    }
}

static void LogCrashCase(
    const std::string& library,
    const std::string& mode,
    const std::string& test_type,
    const RealExpression& expr,
    const std::map<std::string, std::string>& results)
{
    try {
        std::string mwe_path = eidolon_mwe::generate_real_mwe(library, mode, expr, results);

        std::string log_filename = resolve_crash_log_path(library, mode);

        std::ofstream log_file(log_filename, std::ios_base::app);
        if (!log_file.is_open()) {
            std::cerr << "!!! CRITICAL: Failed to open crash log file: " << log_filename << std::endl;
            return;
        }

        std::time_t t = std::time(nullptr);
        std::tm tm = localtime_safe(t);
        log_file << "==========================================================\n";
        log_file << "CRASH DETECTED at " << std::put_time(&tm, "%Y-%m-%d %H:%M:%S") << "\n";
        log_file << "----------------------------------------------------------\n";
        log_file << "Test Info:\n";
        log_file << "  Library: " << library << "\n";
        log_file << "  Mode:    " << mode << "\n";
        log_file << "  Type:    " << test_type << "\n";
        if (!mwe_path.empty()) log_file << "  MWE:     " << mwe_path << "\n";
        log_file << "----------------------------------------------------------\n";

        log_file << "Parsed Input:\n";
        log_file << std::fixed << std::setprecision(10);
        log_file << "  x = " << expr.x << ", y = " << expr.y
                 << ", y_op = " << static_cast<int>(expr.y_op)
                 << ", rot = " << expr.rot_steps << "\n";
        log_file << "  coeffs = { ";
        for (size_t i = 0; i < expr.coeffs.size(); ++i) {
            log_file << expr.coeffs[i] << (i == expr.coeffs.size() - 1 ? "" : ", ");
        }
        log_file << " }\n";
        log_file << std::defaultfloat;

        log_file << "----------------------------------------------------------\n";
        log_file << "Results:\n";
        for (const auto& pair : results) {
            log_file << "  - " << std::setw(10) << std::left << (pair.first + ":") << pair.second << "\n";
        }
        log_file << "==========================================================\n\n";

        log_file.close();
        std::cerr << "!!! Inconsistency detected! Details logged to " << log_filename << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "[Driver] Warning: failed to log crash case: " << e.what() << std::endl;
    }
}

static void LogCrashCase(
    const std::string& library,
    const std::string& mode,
    const std::string& test_type,
    const BoolExpression& expr,
    const std::map<std::string, std::string>& results)
{
    try {
        std::string mwe_path = eidolon_mwe::generate_bool_mwe(library, mode, expr, results);

        std::string log_filename = resolve_crash_log_path(library, mode);

        std::ofstream log_file(log_filename, std::ios_base::app);
        if (!log_file.is_open()) {
            std::cerr << "!!! CRITICAL: Failed to open crash log file: " << log_filename << std::endl;
            return;
        }

        std::time_t t = std::time(nullptr);
        std::tm tm = localtime_safe(t);
        log_file << "==========================================================\n";
        log_file << "CRASH DETECTED at " << std::put_time(&tm, "%Y-%m-%d %H:%M:%S") << "\n";
        log_file << "----------------------------------------------------------\n";
        log_file << "Test Info:\n";
        log_file << "  Library: " << library << "\n";
        log_file << "  Mode:    " << mode << "\n";
        log_file << "  Type:    " << test_type << "\n";
        if (!mwe_path.empty()) log_file << "  MWE:     " << mwe_path << "\n";
        log_file << "----------------------------------------------------------\n";

        log_file << "Parsed Input:\n";
        log_file << "  expression = " << eidolon_expr::format_bool_expression(expr) << "\n";

        log_file << "----------------------------------------------------------\n";
        log_file << "Results:\n";
        for (const auto& pair : results) {
            log_file << "  - " << std::setw(10) << std::left << (pair.first + ":") << pair.second << "\n";
        }
        log_file << "==========================================================\n\n";

        log_file.close();
        std::cerr << "!!! Inconsistency detected! Details logged to " << log_filename << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "[Driver] Warning: failed to log crash case: " << e.what() << std::endl;
    }
}

Driver::Driver() = default;
Driver::~Driver() = default;

std::optional<int64_t> Driver::get_plaintext_modulus_from_executor() const {
    if (fhe_executor) {
        return fhe_executor->get_plaintext_modulus();
    }
    return std::nullopt;
}

void Driver::initialize(const std::string& library_name, const std::string& test_mode) {
    std::string canonical_lib = (library_name == "HElib" || library_name == "helib") ? "HELib" : library_name;
    std::cout << "[Driver] Initializing..." << std::endl;
    native_executor = std::make_unique<NativeExecutor>();
    if (!(eidolon_api_fuzz::is_enabled() && eidolon_api_fuzz::supports(canonical_lib, test_mode))) {
        try {
            fhe_executor = std::make_unique<FheExecutor>(canonical_lib, test_mode);
        } catch (const std::exception& e) {
            std::cerr << "[Driver] Failed to create FheExecutor: " << e.what() << std::endl;
            throw;
        }
    }
    is_initialized = true;
    current_mode = test_mode;
    current_library = canonical_lib;
    std::cout << "[Driver] Initialization complete." << std::endl;
}

void Driver::run(const uint8_t* data, size_t size) {
    if (!is_initialized) return;

    if (eidolon_api_fuzz::is_enabled() && eidolon_api_fuzz::supports(current_library, current_mode)) {
        eidolon_api_fuzz::run_api_fuzz(current_library, current_mode, data, size);
        FeedbackContext::getInstance().maybeFlushStats();
        check_sic_limit_and_exit_if_needed();
        return;
    }

    if (current_library == "OpenFHE" && current_mode == "TFHE") {
        run_boolean_logic_test(data, size);
    } else if (current_library == "TFHE" && current_mode == "TFHE") {
        run_integer_test(data, size);
    } else if (current_mode == "BFV" || current_mode == "BGV") {
        run_integer_test(data, size);
    } else if (current_mode == "CKKS") {
        run_real_test(data, size);
    } else {
        std::cerr << "[Driver] Warning: Unsupported library/mode combination: "
                  << current_library << "/" << current_mode << std::endl;
    }
}

void Driver::run_boolean_logic_test(const uint8_t* data, size_t size) {
    BoolExpression expr;
    if (!eidolon_expr::parse_bool_expression(data, size, expr)) return;
    const std::string formatted = eidolon_expr::format_bool_expression(expr);

    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    auto eval_once = [&]() {
        std::map<std::string, std::string> res;
        res["Native"] = native_executor->execute_logical_expression(formatted);
        res["FHE (Standard)"] = fhe_executor->execute_logical_expression(formatted, EvaluationStrategy::STANDARD);
        res["FHE (Factor)"] = fhe_executor->execute_logical_expression(formatted, EvaluationStrategy::FACTOR);
        res["FHE (Horner)"] = fhe_executor->execute_logical_expression(formatted, EvaluationStrategy::HORNER);
        return res;
    };

    TestCaseGuard guard(fb, data, size);
    std::map<std::string, std::string> results = eval_once();
    OracleVerdict verdict = eidolon_oracle::evaluate_bool_oracle(results);
    const bool is_valid = (verdict.status == OracleStatus::Valid);
    if (is_valid) {
        fb.recordValidInput();
    }
    NoiseRegion region = fb.endTestCase(is_valid, data, size);
    guard.release();
    if (is_valid && region == NoiseRegion::Low) {
        fb.recordBoundarySeed(data, size);
    }

    if (verdict.status == OracleStatus::CandidateMismatch) {
        fb.recordRawMismatch();
        bool confirmed = true;
        if (is_reexec_dedup_enabled()) {
            auto re_results = eval_once();
            confirmed = eidolon_oracle::is_deterministic_bool_mismatch(results, re_results);
        }
        if (confirmed) {
            fb.recordConfirmedBug();
            LogCrashCase(current_library, current_mode, "Boolean Logic", expr, results);
        }
    }

    check_sic_limit_and_exit_if_needed();
}

void Driver::run_real_test(const uint8_t* data, size_t size) {
    RealExpression expr;
    if (!eidolon_expr::parse_real_expression(data, size, expr)) return;
    if (expr.coeffs.empty()) expr.coeffs.push_back(0.0);
    if (!std::isfinite(expr.x) || !std::isfinite(expr.y) ||
        std::abs(expr.x) > 1e100 || std::abs(expr.y) > 1e100 ||
        std::any_of(expr.coeffs.begin(), expr.coeffs.end(),
                    [](double c) { return !std::isfinite(c) || std::abs(c) > 1e100; })) {
        return;
    }

    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    auto eval_once = [&]() {
        std::map<std::string, std::string> res;
        res["Native"] = native_executor->execute(expr);
        res["Horner"] = fhe_executor->execute(expr, EvaluationStrategy::HORNER);
        res["Standard"] = fhe_executor->execute(expr, EvaluationStrategy::STANDARD);
        if (current_library == "SEAL" || current_library == "HELib" || current_library == "OpenFHE") {
            res["Factor"] = fhe_executor->execute(expr, EvaluationStrategy::FACTOR);
        }
        return res;
    };

    const double tolerance = 0.5;
    TestCaseGuard guard(fb, data, size);
    std::map<std::string, std::string> results = eval_once();
    OracleVerdict verdict = eidolon_oracle::evaluate_real_oracle(
        results, tolerance, fb.getCurrentCaseMinNoise());

    const bool is_valid = (verdict.status == OracleStatus::Valid);
    if (is_valid) {
        fb.recordValidInput();
    }
    NoiseRegion region = fb.endTestCase(is_valid, data, size);
    guard.release();
    if (is_valid && region == NoiseRegion::Low) {
        fb.recordBoundarySeed(data, size);
    }

    if (verdict.status == OracleStatus::CandidateMismatch) {
        fb.recordRawMismatch();
        bool confirmed = true;
        if (is_reexec_dedup_enabled()) {
            auto re_results = eval_once();
            confirmed = eidolon_oracle::is_deterministic_real_mismatch(results, re_results, tolerance);
        }
        if (confirmed) {
            fb.recordConfirmedBug();
            LogCrashCase(current_library, current_mode, "Real (CKKS)", expr, results);
        }
    }

    check_sic_limit_and_exit_if_needed();
}

void Driver::run_integer_test(const uint8_t* data, size_t size) {
    auto p_opt = fhe_executor->get_plaintext_modulus();
    if (!p_opt) {
        assert(false && "Integer scheme must provide a plaintext modulus.");
        return;
    }
    const int64_t P = *p_opt;

    IntExpression expr;
    if (!eidolon_expr::parse_int_expression(data, size, expr)) return;
    if (expr.coeffs.empty()) return;

    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    NativeOutputFormat native_format = (current_library == "SEAL" && current_mode == "BFV")
                                     ? NativeOutputFormat::HEX_MODULAR
                                     : NativeOutputFormat::DECIMAL_SYMMETRIC;

    auto eval_once = [&]() {
        std::map<std::string, std::string> res;
        res["Native"] = native_executor->execute(expr, P, native_format);
        res["Horner"] = fhe_executor->execute(expr, EvaluationStrategy::HORNER);
        res["Standard"] = fhe_executor->execute(expr, EvaluationStrategy::STANDARD);
        if (current_library == "SEAL" || current_library == "OpenFHE" ||
            current_library == "HELib" || current_library == "TFHE") {
            res["Factor"] = fhe_executor->execute(expr, EvaluationStrategy::FACTOR);
        }
        return res;
    };

    TestCaseGuard guard(fb, data, size);
    std::map<std::string, std::string> results = eval_once();
    OracleVerdict verdict = eidolon_oracle::evaluate_int_oracle(
        results, fb.getCurrentCaseMinNoise());

    const bool is_valid = (verdict.status == OracleStatus::Valid);
    if (is_valid) {
        fb.recordValidInput();
    }
    NoiseRegion region = fb.endTestCase(is_valid, data, size);
    guard.release();
    if (is_valid && region == NoiseRegion::Low) {
        fb.recordBoundarySeed(data, size);
    }

    if (verdict.status == OracleStatus::CandidateMismatch) {
        fb.recordRawMismatch();
        bool confirmed = true;
        if (is_reexec_dedup_enabled()) {
            auto re_results = eval_once();
            confirmed = eidolon_oracle::is_deterministic_int_mismatch(results, re_results);
        }
        if (confirmed) {
            fb.recordConfirmedBug();
            LogCrashCase(current_library, current_mode, "Integer", expr, P, results);
        }
    }

    check_sic_limit_and_exit_if_needed();
}
