#pragma once

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <locale>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

enum class FheApiOp : uint8_t {
    ENC_DEC = 0,
    ADD_CT_CT = 1,
    ADD_CT_PT = 2,
    MULT_CT_CT = 3,
    MULT_CT_PT = 4,
    NUM_OPS = 5
};

struct BaselineStats {
    static BaselineStats& getInstance() {
        static BaselineStats inst;
        return inst;
    }

    void configure(const std::string& tool, const std::string& lib,
                   const std::string& mode, const std::string& stats_path) {
        std::lock_guard<std::mutex> lk(mtx);
        tool_name = tool;
        library_name = lib;
        test_mode = mode;
        stats_file = stats_path;
        has_stats_file.store(!stats_path.empty(), std::memory_order_relaxed);
    }

    void resetForTests() {
        std::lock_guard<std::mutex> lk(mtx);
        tool_name.clear();
        library_name.clear();
        test_mode.clear();
        stats_file.clear();
        has_stats_file.store(false, std::memory_order_relaxed);
        has_flushed = false;
        last_flush = {};
        sic.store(0);
        vic.store(0);
        sic_limit.store(0);
        discrepancies.store(0);
    }

    void setSICLimit(uint64_t lim) { sic_limit.store(lim); }
    uint64_t recordSIC() { return sic.fetch_add(1) + 1; }
    uint64_t recordVIC() { return vic.fetch_add(1) + 1; }
    void recordDiscrepancy() { discrepancies.fetch_add(1); }

    bool limitReached() const {
        uint64_t lim = sic_limit.load();
        return lim > 0 && sic.load() >= lim;
    }

    void maybeFlushPeriodically() {
        if (!has_stats_file.load(std::memory_order_relaxed)) return;
        std::unique_lock<std::mutex> lk(mtx, std::try_to_lock);
        if (!lk.owns_lock()) return;
        auto now = std::chrono::steady_clock::now();
        if (has_flushed &&
            std::chrono::duration_cast<std::chrono::seconds>(now - last_flush).count() < 2) {
            return;
        }
        last_flush = now;
        has_flushed = true;
        flushLocked();
    }

    void flush() {
        std::lock_guard<std::mutex> lk(mtx);
        flushLocked();
    }

private:
    BaselineStats() = default;

    static std::string jsonString(const std::string& text) {
        static constexpr char hex[] = "0123456789abcdef";
        std::string result(1, '"');
        for (unsigned char ch : text) {
            if (ch < 0x20) {
                result += "\\u00";
                result += hex[ch >> 4];
                result += hex[ch & 15];
            } else {
                if (ch == '"' || ch == '\\') result += '\\';
                result += static_cast<char>(ch);
            }
        }
        return result + '"';
    }

    void flushLocked() const {
        if (stats_file.empty()) return;
        const std::string tmp_path = stats_file + ".tmp";
        std::ofstream out(tmp_path);
        if (!out.is_open()) return;
        out.imbue(std::locale::classic());
        const uint64_t s = sic.load();
        const uint64_t v = vic.load();
        out << "{\n"
            << "  \"tool\": " << jsonString(tool_name) << ",\n"
            << "  \"library\": " << jsonString(library_name) << ",\n"
            << "  \"mode\": " << jsonString(test_mode) << ",\n"
            << "  \"sic\": " << s << ",\n"
            << "  \"vic\": " << v << ",\n"
            << "  \"valid_ratio_pct\": ";
        if (s == 0) {
            out << "null";
        } else {
            out << std::fixed << std::setprecision(2)
                << (100.0 * static_cast<double>(v) / static_cast<double>(s));
        }
        out << ",\n"
            << "  \"discrepancies\": " << discrepancies.load() << "\n"
            << "}\n";
        out.close();
        if (!out || std::rename(tmp_path.c_str(), stats_file.c_str()) != 0) {
            std::remove(tmp_path.c_str());
        }
    }

    std::mutex mtx;
    std::string tool_name;
    std::string library_name;
    std::string test_mode;
    std::string stats_file;
    std::atomic<bool> has_stats_file{false};
    bool has_flushed = false;
    std::chrono::steady_clock::time_point last_flush{};
    std::atomic<uint64_t> sic{0};
    std::atomic<uint64_t> vic{0};
    std::atomic<uint64_t> sic_limit{0};
    std::atomic<uint64_t> discrepancies{0};
};

struct OpEvalOutcome {
    bool supported = false;
    bool valid = false;
    bool discrepancy = false;
    std::string fhe_result;
    std::string expected_result;
};

class BaselineFheEngine {
public:
    BaselineFheEngine();
    ~BaselineFheEngine();

    void initialize(const std::string& library_name, const std::string& test_mode);
    int64_t plaintext_modulus() const;
    const std::string& library() const { return lib_; }
    const std::string& mode() const { return mode_; }

    OpEvalOutcome eval_int_api(int64_t a, int64_t b, FheApiOp op, uint32_t repeat_depth = 1);
    OpEvalOutcome eval_real_api(double a, double b, FheApiOp op, uint32_t repeat_depth = 1);
    OpEvalOutcome eval_bool_gate(uint8_t bit_a, uint8_t bit_b, uint8_t gate_id);

    OpEvalOutcome eval_int_poly_standard(int64_t x, const std::vector<int64_t>& coeffs);
    OpEvalOutcome eval_real_poly_standard(double x, const std::vector<double>& coeffs);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    std::string lib_;
    std::string mode_;
};

std::string canonicalize_baseline_lib(const std::string& lib);
void baseline_silence_helib_log();
void baseline_check_sic_limit();
