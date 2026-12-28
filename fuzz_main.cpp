#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
#include <random>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "api_fuzz.h"
#include "driver.h"
#include "expression.h"
#include "feedback.h"
#include "fhe_executor.h"

extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t maxSize);

static Driver fuzz_driver;
static int64_t global_plaintext_modulus = 0;
static std::string global_test_mode;
static std::string global_library_name;
static std::string global_mutator_mode = "noise_aware";
static double global_tau_low_ratio = 0.10;
static double global_tau_high_ratio = 0.80;

static void write_stats_on_exit() {
    FeedbackContext::getInstance().writeStatsIfConfigured();
}

static std::string canonicalize_library(const std::string& lib) {
    if (lib == "HElib" || lib == "helib" || lib == "HELib") return "HELib";
    return lib;
}

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc;
    (void)argv;
    eidolon_silence_helib_log();
    const char* lib_env = std::getenv("FUZZ_LIB");
    const char* mode_env = std::getenv("FUZZ_MODE");

    if (!lib_env || !mode_env) {
        std::cerr << "Error: FUZZ_LIB and FUZZ_MODE environment variables must be set.\n";
        return -1;
    }
    global_library_name = canonicalize_library(lib_env);
    global_test_mode = mode_env;

    if (const char* mut_env = std::getenv("EIDOLON_MUTATOR")) {
        global_mutator_mode = mut_env;
    }
    if (const char* tau_low_env = std::getenv("TAU_LOW_RATIO")) {
        try {
            double v = std::stod(tau_low_env);
            if (v > 0.0 && v < 1.0) global_tau_low_ratio = v;
        } catch (...) {}
    }
    if (const char* tau_high_env = std::getenv("TAU_HIGH_RATIO")) {
        try {
            double v = std::stod(tau_high_env);
            if (v > 0.0 && v <= 1.0) global_tau_high_ratio = v;
        } catch (...) {}
    }
    if (global_tau_low_ratio >= global_tau_high_ratio) {
        global_tau_low_ratio = std::min(0.10, global_tau_high_ratio * 0.5);
    }

    auto& fb = FeedbackContext::getInstance();
    if (const char* sic_limit_env = std::getenv("SIC_LIMIT")) {
        try {
            fb.setSICLimit(std::stoull(sic_limit_env));
        } catch (...) {}
    }
    if (const char* stats_file_env = std::getenv("EIDOLON_STATS_FILE")) {
        fb.setStatsFile(stats_file_env);
    }
    fb.setRunMetadata(global_library_name, global_test_mode, global_mutator_mode,
                      global_tau_low_ratio, global_tau_high_ratio);
    std::atexit(write_stats_on_exit);

    std::cout << "---  Eidolon ---" << std::endl;
    std::cout << "[+] Target Library: " << global_library_name << std::endl;
    std::cout << "[+] Test Mode     : " << global_test_mode << std::endl;
    std::cout << "[+] Mutator       : " << global_mutator_mode
              << " (tau_low=" << global_tau_low_ratio
              << ", tau_high=" << global_tau_high_ratio << ")" << std::endl;
    std::cout << "---------------------------------------" << std::endl;

    try {
        fuzz_driver.initialize(global_library_name, global_test_mode);
    } catch (const std::exception& e) {
        std::cerr << "Fatal Error during initialization: " << e.what() << std::endl;
        return -1;
    }

    if (global_test_mode == "BFV" || global_test_mode == "BGV" ||
        (global_library_name == "TFHE" && global_test_mode == "TFHE")) {
        auto p_opt = fuzz_driver.get_plaintext_modulus_from_executor();
        if (p_opt && *p_opt > 0) {
            global_plaintext_modulus = *p_opt;
            std::cout << "[FuzzerInitialize] Plaintext modulus set to: " << global_plaintext_modulus << std::endl;
        } else {
            std::cerr << "[FuzzerInitialize] Warning: Could not get valid plaintext modulus. Using fallback 2048." << std::endl;
            global_plaintext_modulus = 2048;
        }
    }

    fb.writeStatsIfConfigured();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size) {
    fuzz_driver.run(Data, Size);
    return 0;
}

namespace {

std::string mutate_bool_tree(const std::string& tree, bool grow, std::mt19937& rng) {
    static const char* kBinOps[6] = {"NAND", "XNOR", "AND", "NOR", "XOR", "OR"};
    if (tree.empty()) {
        return eidolon_expr::build_deterministic_bool_tree(2, rng);
    }
    int action = static_cast<int>(rng() % 4);
    if (grow && tree.size() < 220 && action <= 1) {
        if (action == 0) {
            return "(NOT " + tree + ")";
        }
        std::string extra = eidolon_expr::build_deterministic_bool_tree(1 + static_cast<int>(rng() % 2), rng);
        return "(" + tree + " " + kBinOps[rng() % 6] + " " + extra + ")";
    }
    if (!grow && action == 0 && tree.size() > 16) {
        return eidolon_expr::build_deterministic_bool_tree(1 + static_cast<int>(rng() % 2), rng);
    }
    std::string out = tree;
    std::vector<size_t> bit_positions;
    for (size_t i = 0; i < out.size(); ++i) {
        if (out[i] == '0' || out[i] == '1') bit_positions.push_back(i);
    }
    if (!bit_positions.empty() && (rng() % 2 == 0)) {
        size_t pos = bit_positions[rng() % bit_positions.size()];
        out[pos] = (out[pos] == '0') ? '1' : '0';
        return out;
    }
    std::vector<std::pair<size_t, size_t>> op_spans;
    for (size_t i = 0; i < out.size(); ++i) {
        if (i > 0 && std::isalpha(static_cast<unsigned char>(out[i - 1]))) continue;
        for (const char* op : kBinOps) {
            const size_t len = std::strlen(op);
            if (out.compare(i, len, op) == 0 &&
                (i + len == out.size() || !std::isalpha(static_cast<unsigned char>(out[i + len])))) {
                op_spans.emplace_back(i, len);
                i += len - 1;
                break;
            }
        }
    }
    if (!op_spans.empty()) {
        const auto [pos, len] = op_spans[rng() % op_spans.size()];
        out.replace(pos, len, kBinOps[rng() % 6]);
    }
    return out;
}

}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size,
                                          size_t maxSize, unsigned int seed) {
    std::mt19937 rng(seed);
    auto rand_int = [&](int lo, int hi) -> int {
        if (hi <= lo) return lo;
        std::uniform_int_distribution<int> dist(lo, hi);
        return dist(rng);
    };
    auto rand_double = [&](double lo, double hi) -> double {
        std::uniform_real_distribution<double> dist(lo, hi);
        return dist(rng);
    };

    if ((eidolon_api_fuzz::is_enabled() &&
         eidolon_api_fuzz::supports(global_library_name, global_test_mode)) ||
        global_mutator_mode == "coverage" || global_mutator_mode == "default") {
        return LLVMFuzzerMutate(data, size, maxSize);
    }

    auto& fb = FeedbackContext::getInstance();

    NoiseRegion region = fb.getLastRegion();
    if (auto seed_entry = fb.lookupSeedNoise(data, size)) {
        region = seed_entry->region;
    }

    bool use_low_noise_mutator = false;
    bool aggressive_retreat = false;
    bool aggressive_growth = false;

    if (global_mutator_mode == "only_low_noise") {
        use_low_noise_mutator = true;
    } else if (global_mutator_mode == "only_high_noise") {
        use_low_noise_mutator = false;
    } else {
        switch (region) {
            case NoiseRegion::Overflow:
                use_low_noise_mutator = true;
                aggressive_retreat = true;
                break;
            case NoiseRegion::Low:
                use_low_noise_mutator = true;
                if (rand_int(0, 99) < 35) {
                    size_t sampled = fb.sampleBoundarySeed(rng, data, maxSize);
                    if (sampled >= 4) size = sampled;
                }
                break;
            case NoiseRegion::High:
                if (fb.boundarySeedCount() > 0 && rand_int(0, 99) < 50) {
                    size_t sampled = fb.sampleBoundarySeed(rng, data, maxSize);
                    if (sampled >= 4) {
                        size = sampled;
                        fb.recordShallowDeprioritized();
                        use_low_noise_mutator = true;
                        break;
                    }
                }
                use_low_noise_mutator = false;
                aggressive_growth = true;
                break;
            case NoiseRegion::Mid:
            case NoiseRegion::Unknown:
            default:
                use_low_noise_mutator = false;
                break;
        }
    }

    bool is_ckks = (global_test_mode == "CKKS");
    bool is_bool = (global_library_name == "OpenFHE" && global_test_mode == "TFHE");

    if (is_bool) {
        BoolExpression be;
        if (!eidolon_expr::parse_bool_expression(data, size, be)) {
            be.tree = eidolon_expr::build_deterministic_bool_tree(rand_int(1, 3), rng);
            be.post_op = BinFhePostOp::None;
            be.post_val = 0;
        }
        if (global_mutator_mode == "random") {
            be.tree = eidolon_expr::build_deterministic_bool_tree(rand_int(1, 4), rng);
            be.post_op = static_cast<BinFhePostOp>(rand_int(0, 4));
            be.post_val = static_cast<uint8_t>(rand_int(0, 255));
        } else {
            be.tree = mutate_bool_tree(be.tree, !use_low_noise_mutator, rng);
            if (rand_int(0, 99) < 35) {
                be.post_op = static_cast<BinFhePostOp>(rand_int(0, 4));
                be.post_val = static_cast<uint8_t>(rand_int(0, 255));
            }
        }
        size_t out = eidolon_expr::encode_bool_expression(data, maxSize, be);
        return out ? out : LLVMFuzzerMutate(data, size, maxSize);
    }

    int32_t coeff_range = (global_plaintext_modulus > 4)
                              ? static_cast<int32_t>(std::min<int64_t>(global_plaintext_modulus / 2 - 1, 32767))
                              : 1023;
    if (coeff_range < 2) coeff_range = 2;

    if (global_mutator_mode == "random") {
        uint32_t count = static_cast<uint32_t>(rand_int(1, 16));
        if (is_ckks) {
            RealExpression re;
            re.x = rand_double(-500.0, 500.0);
            re.y = rand_double(-500.0, 500.0);
            re.y_op = static_cast<BivariateOp>(rand_int(0, 2));
            re.rot_steps = rand_int(0, 3);
            re.coeffs.resize(count);
            for (auto& c : re.coeffs) c = rand_double(-500.0, 500.0);
            size_t out = eidolon_expr::encode_real_expression(data, maxSize, re);
            return out ? out : 0;
        } else {
            IntExpression ie;
            ie.x = rand_int(-coeff_range, coeff_range);
            ie.y = rand_int(-coeff_range, coeff_range);
            ie.y_op = static_cast<BivariateOp>(rand_int(0, 2));
            ie.rot_steps = rand_int(0, 3);
            ie.coeffs.resize(count);
            for (auto& c : ie.coeffs) c = rand_int(-coeff_range, coeff_range);
            size_t out = eidolon_expr::encode_int_expression(data, maxSize, ie);
            return out ? out : 0;
        }
    }

    const uint32_t max_len = is_ckks ? 5u : ((global_test_mode == "BGV") ? 10u : 6u);
    const bool supports_rot = !(global_library_name == "SEAL" && global_test_mode == "BFV") &&
                              !(global_library_name == "TFHE");

    if (rand_int(0, 99) < 5 || size < 12) {
        if (is_ckks) {
            RealExpression re;
            re.x = rand_double(-5.0, 5.0);
            re.coeffs.resize(static_cast<size_t>(rand_int(2, 3)));
            for (auto& c : re.coeffs) c = rand_double(-10.0, 10.0);
            size_t out = eidolon_expr::encode_real_expression(data, maxSize, re);
            return out ? out : LLVMFuzzerMutate(data, size, maxSize);
        } else {
            IntExpression ie;
            ie.x = rand_int(-std::min(coeff_range, 64), std::min(coeff_range, 64));
            ie.coeffs.resize(static_cast<size_t>(rand_int(2, 3)));
            for (auto& c : ie.coeffs) c = rand_int(-std::min(coeff_range, 64), std::min(coeff_range, 64));
            if (ie.coeffs[0] == 0) ie.coeffs[0] = 1;
            size_t out = eidolon_expr::encode_int_expression(data, maxSize, ie);
            return out ? out : LLVMFuzzerMutate(data, size, maxSize);
        }
    }

    if (is_ckks) {
        RealExpression re;
        if (!eidolon_expr::parse_real_expression(data, size, re)) {
            re.x = rand_double(-5.0, 5.0);
            re.coeffs = {rand_double(-5.0, 5.0), rand_double(-5.0, 5.0)};
        }
        if (!std::isfinite(re.x)) re.x = rand_double(-5.0, 5.0);
        if (!std::isfinite(re.y)) re.y = rand_double(-5.0, 5.0);
        for (auto& c : re.coeffs) {
            if (!std::isfinite(c)) c = rand_double(-5.0, 5.0);
        }

        if (use_low_noise_mutator) {
            if (aggressive_retreat) {
                if (re.y_op == BivariateOp::MulY) {
                    re.y_op = BivariateOp::AddY;
                } else if (re.coeffs.size() > 2) {
                    re.coeffs.pop_back();
                }
                re.x = std::clamp(re.x * 0.5, -20.0, 20.0);
            } else {
                int action = rand_int(0, 3);
                if (action == 0 && re.coeffs.size() > 2) {
                    re.coeffs.pop_back();
                } else if (action == 1) {
                    int idx = rand_int(0, static_cast<int>(re.coeffs.size()) - 1);
                    re.coeffs[idx] *= 0.5;
                } else if (action == 2) {
                    re.y_op = BivariateOp::AddY;
                    re.y = rand_double(-5.0, 5.0);
                } else {
                    re.x = std::clamp(re.x * 0.5 + rand_double(-1.0, 1.0), -20.0, 20.0);
                }
            }
        } else {
            int steps = aggressive_growth ? 2 : 1;
            for (int s = 0; s < steps; ++s) {
                int action = (aggressive_growth && s == 0 && re.coeffs.size() < max_len) ? 0 : rand_int(0, 4);
                if (action == 0 && re.coeffs.size() < max_len) {
                    re.coeffs.push_back(rand_double(-50.0, 50.0));
                } else if (action == 1) {
                    int idx = rand_int(0, static_cast<int>(re.coeffs.size()) - 1);
                    re.coeffs[idx] = std::clamp(re.coeffs[idx] * 2.0 + rand_double(-10.0, 10.0), -1000.0, 1000.0);
                } else if (action == 2) {
                    re.y_op = BivariateOp::MulY;
                    re.y = rand_double(-20.0, 20.0);
                } else if (action == 3 && supports_rot) {
                    re.rot_steps = rand_int(0, 3);
                } else {
                    re.x = std::clamp(re.x + rand_double(-10.0, 10.0), -100.0, 100.0);
                }
            }
        }

        size_t out = eidolon_expr::encode_real_expression(data, maxSize, re);
        if (!out) {
            re.y_op = BivariateOp::None;
            re.rot_steps = 0;
            out = eidolon_expr::encode_real_expression(data, maxSize, re);
        }
        return out ? out : size;
    } else {
        IntExpression ie;
        if (!eidolon_expr::parse_int_expression(data, size, ie)) {
            ie.x = rand_int(-32, 32);
            ie.coeffs = {rand_int(1, std::min(coeff_range, 64)), rand_int(-32, 32)};
        }
        ie.x = std::clamp<int64_t>(ie.x, -coeff_range, coeff_range);
        ie.y = std::clamp<int64_t>(ie.y, -coeff_range, coeff_range);
        for (auto& c : ie.coeffs) {
            c = std::clamp<int64_t>(c, -coeff_range, coeff_range);
        }

        if (use_low_noise_mutator) {
            if (aggressive_retreat) {
                if (ie.y_op == BivariateOp::MulY) {
                    ie.y_op = BivariateOp::AddY;
                } else if (ie.coeffs.size() > 2) {
                    ie.coeffs.pop_back();
                }
                int idx = rand_int(0, static_cast<int>(ie.coeffs.size()) - 1);
                ie.coeffs[idx] /= 2;
            } else {
                int action = rand_int(0, 4);
                if (action == 0 && ie.coeffs.size() > 2) {
                    ie.coeffs.pop_back();
                } else if (action == 1) {
                    int idx = rand_int(0, static_cast<int>(ie.coeffs.size()) - 1);
                    ie.coeffs[idx] /= 2;
                } else if (action == 2) {
                    ie.y_op = BivariateOp::AddY;
                    ie.y = rand_int(-std::min(coeff_range, 128), std::min(coeff_range, 128));
                } else if (action == 3 && ie.coeffs.size() > 2) {
                    int idx = rand_int(1, static_cast<int>(ie.coeffs.size()) - 1);
                    ie.coeffs[idx] = 0;
                } else {
                    int idx = rand_int(0, static_cast<int>(ie.coeffs.size()) - 1);
                    ie.coeffs[idx] = std::clamp<int64_t>(ie.coeffs[idx] + rand_int(-3, 3), -coeff_range, coeff_range);
                }
            }
        } else {
            int steps = aggressive_growth ? 2 : 1;
            for (int s = 0; s < steps; ++s) {
                int action = (aggressive_growth && s == 0 && ie.coeffs.size() < max_len) ? 0 : rand_int(0, 5);
                if (action == 0 && ie.coeffs.size() < max_len) {
                    ie.coeffs.push_back(rand_int(-coeff_range, coeff_range));
                } else if (action == 1) {
                    int idx = rand_int(0, static_cast<int>(ie.coeffs.size()) - 1);
                    int64_t delta = rand_int(-10, 10);
                    ie.coeffs[idx] = std::clamp<int64_t>(ie.coeffs[idx] * 2 + delta, -coeff_range, coeff_range);
                } else if (action == 2) {
                    ie.y_op = BivariateOp::MulY;
                    ie.y = rand_int(-coeff_range, coeff_range);
                } else if (action == 3 && supports_rot) {
                    ie.rot_steps = rand_int(0, 3);
                } else if (action == 4) {
                    if (rand_int(0, 1) == 0) {
                        ie.x = -ie.x;
                    } else {
                        int idx = rand_int(0, static_cast<int>(ie.coeffs.size()) - 1);
                        ie.coeffs[idx] = -ie.coeffs[idx];
                    }
                } else {
                    ie.x = rand_int(-coeff_range, coeff_range);
                }
            }
        }

        size_t out = eidolon_expr::encode_int_expression(data, maxSize, ie);
        if (!out) {
            ie.y_op = BivariateOp::None;
            ie.rot_steps = 0;
            out = eidolon_expr::encode_int_expression(data, maxSize, ie);
        }
        return out ? out : size;
    }
}
