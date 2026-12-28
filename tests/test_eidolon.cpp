#include "driver.h"
#include "equivalence.h"
#include "expression.h"
#include "feedback.h"
#include "fhe_executor.h"
#include "mwe_generator.h"
#include "native_executor.h"
#include "oracle.h"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <sys/wait.h>
#include <unistd.h>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const std::string& msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        ++g_failures;
    } else {
        std::cout << "[PASS] " << msg << "\n";
    }
}

int64_t eval_int_direct_mod(int64_t x, const std::vector<int64_t>& c, int64_t p) {
    __int128 xm = (static_cast<__int128>(x) % p + p) % p;
    __int128 acc = 0;
    for (int64_t ci : c) {
        __int128 cm = (static_cast<__int128>(ci) % p + p) % p;
        acc = (acc * xm + cm) % p;
    }
    int64_t r = static_cast<int64_t>(acc);
    if (r > p / 2) r -= p;
    return r;
}

int64_t eval_factored_int_mod(int64_t x, const FactoredIntPoly& f, int64_t p) {
    auto mod_p = [p](__int128 v) -> __int128 {
        __int128 r = v % p;
        return r < 0 ? r + p : r;
    };
    __int128 res = 0;
    if (f.has_algebraic_factors()) {
        res = mod_p(f.scale);
        for (int64_t r : f.linear_roots) {
            res = mod_p(res * mod_p(static_cast<__int128>(x) - r));
        }
        __int128 rem = 0;
        for (int64_t c : f.remainder) {
            rem = mod_p(rem * mod_p(x) + mod_p(c));
        }
        res = mod_p(res * rem);
    } else {
        __int128 x2 = mod_p(static_cast<__int128>(x) * static_cast<__int128>(x));
        __int128 ev = 0;
        for (int64_t c : f.even_in_x2) ev = mod_p(ev * x2 + mod_p(c));
        __int128 od = 0;
        for (int64_t c : f.odd_in_x2) od = mod_p(od * x2 + mod_p(c));
        res = mod_p(ev + mod_p(x) * od);
    }
    int64_t out = static_cast<int64_t>(res);
    if (out > p / 2) out -= p;
    return out;
}

double eval_real_direct(double x, const std::vector<double>& c) {
    double acc = 0.0;
    for (double ci : c) acc = acc * x + ci;
    return acc;
}

double eval_factored_real(double x, const FactoredRealPoly& f) {
    if (f.has_algebraic_factors()) {
        double res = f.scale;
        for (double r : f.linear_roots) res *= (x - r);
        double rem = 0.0;
        for (double c : f.remainder) rem = rem * x + c;
        return res * rem;
    }
    double x2 = x * x;
    double ev = 0.0;
    for (double c : f.even_in_x2) ev = ev * x2 + c;
    double od = 0.0;
    for (double c : f.odd_in_x2) od = od * x2 + c;
    return ev + x * od;
}

void test_native_executor_overflow_free() {
    NativeExecutor ne;
    const int64_t p = 65537;
    std::vector<int64_t> coeffs = {30001, 29999, 25000, 19999, 12345, 7777};
    int64_t x = 32000;
    std::string got = ne.execute(x, coeffs, p, NativeOutputFormat::DECIMAL_SYMMETRIC);
    std::string want = std::to_string(eval_int_direct_mod(x, coeffs, p));
    check(got == want, "NativeExecutor high-degree modular arithmetic has no int64 overflow (" + got + " == " + want + ")");
}

void test_equivalence_factorization() {
    auto f1 = factor_int_polynomial({1, 2, 1});
    check(f1.has_algebraic_factors() && f1.linear_roots.size() == 2 &&
              f1.linear_roots[0] == -1 && f1.linear_roots[1] == -1 && f1.scale == 1,
          "factor_int_polynomial factors x^2 + 2x + 1 into (x+1)(x+1)");

    auto f2 = factor_int_polynomial({4, 4, 4, 4});
    check(f2.has_algebraic_factors() && f2.scale == 4 &&
              f2.linear_roots.size() == 1 && f2.linear_roots[0] == -1 &&
              f2.remainder == std::vector<int64_t>({1, 0, 1}),
          "factor_int_polynomial factors 4x^3+4x^2+4x+4 into 4(x+1)(x^2+1)");

    std::mt19937 rng(42);
    bool all_int_ok = true;
    for (int t = 0; t < 300; ++t) {
        size_t len = static_cast<size_t>((rng() % 7) + 1);
        std::vector<int64_t> coeffs(len);
        for (auto& c : coeffs) c = static_cast<int64_t>(rng() % 100) + 1;
        auto f = factor_int_polynomial(coeffs);
        int64_t x = static_cast<int64_t>(rng() % 200) - 100;
        if (eval_factored_int_mod(x, f, 65537) != eval_int_direct_mod(x, coeffs, 65537)) {
            all_int_ok = false;
            break;
        }
    }
    check(all_int_ok, "factor_int_polynomial agrees with direct evaluation on 300 random polynomials");

    auto r1 = factor_real_polynomial({1.0, 2.0, 1.0});
    check(r1.has_algebraic_factors() && r1.linear_roots.size() == 2,
          "factor_real_polynomial factors x^2 + 2x + 1");

    auto r2 = factor_real_polynomial({4.0, 4.0, 4.0, 4.0});
    check(r2.has_algebraic_factors() && std::abs(r2.scale - 4.0) < 1e-9 && r2.linear_roots.size() == 1,
          "factor_real_polynomial factors 4x^3 + 4x^2 + 4x + 4");

    bool all_real_ok = true;
    std::uniform_real_distribution<double> dist(-5.0, 5.0);
    for (int t = 0; t < 200; ++t) {
        size_t len = static_cast<size_t>((rng() % 6) + 1);
        std::vector<double> coeffs(len);
        for (auto& c : coeffs) c = dist(rng);
        double x = dist(rng);
        auto f = factor_real_polynomial(coeffs);
        double got = eval_factored_real(x, f);
        double want = eval_real_direct(x, coeffs);
        if (std::abs(got - want) > 1e-6 * std::max(1.0, std::abs(want))) {
            all_real_ok = false;
            break;
        }
    }
    check(all_real_ok, "factor_real_polynomial agrees with direct evaluation on 200 random polynomials");
}

void test_feedback_regions_and_boundary_pool() {
    auto& fb = FeedbackContext::getInstance();
    fb.resetForTests();
    fb.setRunMetadata("TestLib", "BFV", "noise_aware", 0.10, 0.80);
    fb.setInitialNoiseBudget(100.0);

    fb.beginTestCase();
    fb.updateNoiseBudget(95.0);
    fb.updateNoiseBudget(90.0);
    auto r_high = fb.endTestCase(true);
    check(r_high == NoiseRegion::High && fb.getNoiseBudget().value_or(-1.0) == 90.0,
          "FeedbackContext classifies eta=90/100 as NoiseRegion::High with min-noise tracking");

    fb.beginTestCase();
    fb.updateNoiseBudget(75.0);
    fb.updateNoiseBudget(50.0);
    auto r_mid = fb.endTestCase(true);
    check(r_mid == NoiseRegion::Mid, "FeedbackContext classifies eta=50/100 as NoiseRegion::Mid");

    fb.beginTestCase();
    fb.updateNoiseBudget(5.0);
    auto r_low = fb.endTestCase(true);
    check(r_low == NoiseRegion::Low, "FeedbackContext classifies eta=5/100 as NoiseRegion::Low");

    const uint8_t seed_bytes[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    fb.recordBoundarySeed(seed_bytes, sizeof(seed_bytes));
    uint8_t out[16] = {0};
    std::mt19937 rng(7);
    size_t n = fb.sampleBoundarySeed(rng, out, sizeof(out));
    check(n == sizeof(seed_bytes) && std::memcmp(out, seed_bytes, sizeof(seed_bytes)) == 0,
          "FeedbackContext boundary seed pool stores and samples boundary seeds");

    fb.beginTestCase();
    fb.updateNoiseBudget(0.0);
    auto r_ovf = fb.endTestCase(false);
    check(r_ovf == NoiseRegion::Overflow &&
              fb.getHighRegionCount() == 1 && fb.getMidRegionCount() == 1 &&
              fb.getLowRegionCount() == 1 && fb.getOverflowRegionCount() == 1,
          "FeedbackContext tracks Overflow/Low/Mid/High region counters accurately");
}

void test_oracle_deduplication() {
    using namespace eidolon_oracle;

    std::map<std::string, std::string> ovf1 = {
        {"Native", "70"}, {"Standard", "-22020"}, {"Horner", "18699"}, {"Factor", "8036"}
    };
    std::map<std::string, std::string> ovf2 = {
        {"Native", "70"}, {"Standard", "-30030"}, {"Horner", "32719"}, {"Factor", "20866"}
    };
    auto v_ovf_with_noise = evaluate_int_oracle(ovf1, 0.0);
    check(v_ovf_with_noise.status == OracleStatus::NoiseOverflow,
          "Oracle immediately classifies exhausted noise budget (eta=0) as NoiseOverflow");
    check(!is_deterministic_int_mismatch(ovf1, ovf2),
          "Oracle re-execution rejects stochastic noise-overflow garbage (different values on rerun)");

    std::map<std::string, std::string> bug_all_1 = {
        {"Native", "36"}, {"Standard", "35"}, {"Horner", "35"}, {"Factor", "35"}
    };
    std::map<std::string, std::string> bug_all_2 = bug_all_1;
    check(evaluate_int_oracle(bug_all_1, 40.0).status == OracleStatus::CandidateMismatch &&
              is_deterministic_int_mismatch(bug_all_1, bug_all_2),
          "Oracle confirms deterministic bug when all strategies deviate identically");

    std::map<std::string, std::string> bug_one_1 = {
        {"Native", "36"}, {"Standard", "36"}, {"Horner", "36"}, {"Factor", "99"}
    };
    std::map<std::string, std::string> bug_one_2 = bug_one_1;
    check(evaluate_int_oracle(bug_one_1, 40.0).status == OracleStatus::CandidateMismatch &&
              is_deterministic_int_mismatch(bug_one_1, bug_one_2),
          "Oracle catches single-strategy deterministic bug instead of swallowing it");

    std::map<std::string, std::string> ckks_bug_1 = {
        {"Native", "1.0"}, {"Standard", "-1.0001"}, {"Horner", "-0.9999"}, {"Factor", "-1.0002"}
    };
    std::map<std::string, std::string> ckks_bug_2 = {
        {"Native", "1.0"}, {"Standard", "-0.9998"}, {"Horner", "-1.0001"}, {"Factor", "-1.0000"}
    };
    check(evaluate_real_oracle(ckks_bug_1, 0.5, 35.0).status == OracleStatus::CandidateMismatch &&
              is_deterministic_real_mismatch(ckks_bug_1, ckks_bug_2, 0.5),
          "Real CKKS oracle confirms deterministic boundary wraparound bug (like Bug #1)");

    std::map<std::string, std::string> ckks_noise_1 = {
        {"Native", "10.0"}, {"Standard", "14523.1"}, {"Horner", "-8821.4"}, {"Factor", "3011.2"}
    };
    std::map<std::string, std::string> ckks_noise_2 = {
        {"Native", "10.0"}, {"Standard", "-4412.7"}, {"Horner", "99214.0"}, {"Factor", "-12841.9"}
    };
    check(!is_deterministic_real_mismatch(ckks_noise_1, ckks_noise_2, 0.5),
          "Real CKKS oracle rejects stochastic noise explosion on re-execution");
}

void test_adapter_int(const std::string& lib, const std::string& mode,
                      const std::vector<std::pair<int64_t, std::vector<int64_t>>>& cases,
                      const std::vector<IntExpression>& ext_cases,
                      bool check_noise) {
    auto& fb = FeedbackContext::getInstance();
    fb.resetForTests();

    NativeExecutor ne;
    FheExecutor fhe(lib, mode);
    auto p_opt = fhe.get_plaintext_modulus();
    check(p_opt.has_value() && *p_opt > 0, lib + "/" + mode + " provides valid plaintext modulus");
    if (!p_opt.has_value() || *p_opt <= 0) return;
    int64_t P = *p_opt;
    NativeOutputFormat fmt = (lib == "SEAL" && mode == "BFV")
                                 ? NativeOutputFormat::HEX_MODULAR
                                 : NativeOutputFormat::DECIMAL_SYMMETRIC;

    if (check_noise) {
        auto eta0 = fb.getInitialNoiseBudget();
        check(eta0.has_value() && *eta0 > 0.0,
              lib + "/" + mode + " records initial noise budget eta0=" + std::to_string(eta0.value_or(-1.0)));
    }

    double prev_linear_noise = -1.0;
    double deg2_noise = -1.0;

    for (const auto& tc : cases) {
        int64_t x = tc.first;
        const auto& coeffs = tc.second;
        std::string native = ne.execute(x, coeffs, P, fmt);

        fb.beginTestCase();
        std::string s_std = fhe.execute(x, coeffs, EvaluationStrategy::STANDARD);
        std::string s_hor = fhe.execute(x, coeffs, EvaluationStrategy::HORNER);
        std::string s_fac = fhe.execute(x, coeffs, EvaluationStrategy::FACTOR);
        auto min_eta = fb.getCurrentCaseMinNoise();
        fb.endTestCase(s_std == native && s_hor == native && s_fac == native);

        std::ostringstream oss;
        oss << lib << "/" << mode << " deg=" << (coeffs.size() - 1) << " x=" << x
            << " (Native=" << native << ", Std=" << s_std << ", Hor=" << s_hor << ", Fac=" << s_fac << ")";
        check(s_std == native && s_hor == native && s_fac == native, oss.str());

        if (check_noise && min_eta.has_value()) {
            if (coeffs.size() == 2) prev_linear_noise = *min_eta;
            if (coeffs.size() >= 3) deg2_noise = *min_eta;
        }
    }

    if (check_noise) {
        check(prev_linear_noise > 0.0 && deg2_noise >= 0.0 && deg2_noise <= prev_linear_noise,
              lib + "/" + mode + " noise budget decreases with degree (" +
                  std::to_string(prev_linear_noise) + " -> " + std::to_string(deg2_noise) + ")");
    }

    for (const auto& e : ext_cases) {
        std::string nat = ne.execute(e, P, fmt);
        std::string s_std = fhe.execute(e, EvaluationStrategy::STANDARD);
        std::string s_hor = fhe.execute(e, EvaluationStrategy::HORNER);
        std::string s_fac = fhe.execute(e, EvaluationStrategy::FACTOR);
        std::ostringstream oss;
        oss << lib << "/" << mode << " ext(x=" << e.x << ",y=" << e.y
            << ",op=" << static_cast<int>(e.y_op) << ",rot=" << e.rot_steps
            << ") Nat=" << nat << " Std=" << s_std << " Hor=" << s_hor << " Fac=" << s_fac;
        check(s_std == nat && s_hor == nat && s_fac == nat, oss.str());
    }
}

void test_adapter_real(const std::string& lib,
                       const std::vector<std::pair<double, std::vector<double>>>& cases,
                       const std::vector<RealExpression>& ext_cases) {
    auto& fb = FeedbackContext::getInstance();
    fb.resetForTests();

    NativeExecutor ne;
    FheExecutor fhe(lib, "CKKS");
    auto eta0 = fb.getInitialNoiseBudget();
    check(eta0.has_value() && *eta0 > 0.0,
          lib + "/CKKS records initial noise budget eta0=" + std::to_string(eta0.value_or(-1.0)));

    for (const auto& tc : cases) {
        double x = tc.first;
        const auto& coeffs = tc.second;
        double native = std::stod(ne.execute(x, coeffs));

        fb.beginTestCase();
        std::string s_std = fhe.execute(x, coeffs, EvaluationStrategy::STANDARD);
        std::string s_hor = fhe.execute(x, coeffs, EvaluationStrategy::HORNER);
        std::string s_fac = fhe.execute(x, coeffs, EvaluationStrategy::FACTOR);
        auto min_eta = fb.getCurrentCaseMinNoise();
        fb.endTestCase(true);

        bool ok = false;
        try {
            double v_std = std::stod(s_std);
            double v_hor = std::stod(s_hor);
            double v_fac = std::stod(s_fac);
            double tol = std::max(0.5, 1e-2 * std::abs(native));
            ok = (std::abs(v_std - native) <= tol &&
                  std::abs(v_hor - native) <= tol &&
                  std::abs(v_fac - native) <= tol);
        } catch (const std::exception&) {}

        std::ostringstream oss;
        oss << lib << "/CKKS deg=" << (coeffs.size() - 1) << " x=" << x
            << " (Native=" << native << ", Std=" << s_std << ", Hor=" << s_hor
            << ", Fac=" << s_fac << ", min_eta=" << min_eta.value_or(-1.0) << ")";
        check(ok && min_eta.has_value() && *min_eta > 0.0, oss.str());
    }

    for (const auto& e : ext_cases) {
        try {
            double nat = std::stod(ne.execute(e));
            double v_std = std::stod(fhe.execute(e, EvaluationStrategy::STANDARD));
            double v_hor = std::stod(fhe.execute(e, EvaluationStrategy::HORNER));
            double v_fac = std::stod(fhe.execute(e, EvaluationStrategy::FACTOR));
            double tol = std::max(0.5, 1e-2 * std::abs(nat));
            std::ostringstream oss;
            oss << lib << "/CKKS ext(x=" << e.x << ",y=" << e.y
                << ",op=" << static_cast<int>(e.y_op) << ",rot=" << e.rot_steps
                << ") Nat=" << nat << " Std=" << v_std << " Hor=" << v_hor << " Fac=" << v_fac;
            check(std::abs(v_std - nat) <= tol && std::abs(v_hor - nat) <= tol && std::abs(v_fac - nat) <= tol,
                  oss.str());
        } catch (const std::exception& ex) {
            std::ostringstream oss;
            oss << lib << "/CKKS ext(x=" << e.x << ",y=" << e.y
                << ",op=" << static_cast<int>(e.y_op) << ",rot=" << e.rot_steps
                << ") unexpected exception: " << ex.what();
            check(false, oss.str());
        }
    }
}

void test_openfhe_bfv_overflow_not_false_positive() {
    auto& fb = FeedbackContext::getInstance();
    fb.resetForTests();

    Driver drv;
    drv.initialize("OpenFHE", "BFV");

    uint64_t x = 2;
    uint32_t cnt = 5;
    int32_t coeffs[5] = {2, 3, 1, 4, 2};
    uint8_t buf[12 + 5 * 4];
    std::memcpy(buf, &x, 8);
    std::memcpy(buf + 8, &cnt, 4);
    std::memcpy(buf + 12, coeffs, sizeof(coeffs));

    drv.run(buf, sizeof(buf));

    check(fb.getConfirmedBugs() == 0,
          "OpenFHE BFV degree-4 noise overflow produces 0 false-positive confirmed bugs");
    check(fb.getLastRegion() == NoiseRegion::Overflow,
          "OpenFHE BFV degree-4 noise overflow classifies into NoiseRegion::Overflow");
    auto entry = fb.lookupSeedNoise(buf, sizeof(buf));
    check(entry.has_value() && entry->region == NoiseRegion::Overflow,
          "Per-seed noise table binds hash(seed) -> NoiseRegion::Overflow");
}

void test_per_seed_noise_binding() {
    auto& fb = FeedbackContext::getInstance();
    fb.resetForTests();
    fb.setRunMetadata("TestLib", "BFV", "noise_aware", 0.10, 0.80);
    fb.setInitialNoiseBudget(100.0);

    const uint8_t seed_a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint8_t seed_b[8] = {9, 10, 11, 12, 13, 14, 15, 16};

    fb.beginTestCase();
    fb.updateNoiseBudget(92.0);
    fb.endTestCase(true, seed_a, sizeof(seed_a));

    fb.beginTestCase();
    fb.updateNoiseBudget(6.0);
    fb.endTestCase(true, seed_b, sizeof(seed_b));

    auto ea = fb.lookupSeedNoise(seed_a, sizeof(seed_a));
    auto eb = fb.lookupSeedNoise(seed_b, sizeof(seed_b));
    check(ea.has_value() && ea->region == NoiseRegion::High &&
              eb.has_value() && eb->region == NoiseRegion::Low &&
              fb.seedTableSize() == 2,
          "FeedbackContext binds distinct NoiseRegions per seed hash (seed_a=High, seed_b=Low)");

    for (uint32_t i = 0; i < 4200; ++i) {
        if (i % 500 == 0) {
            (void)fb.lookupSeedNoise(seed_a, sizeof(seed_a));
        }
        uint8_t buf[8];
        std::memcpy(buf, &i, sizeof(i));
        buf[4] = 0xAA;
        buf[5] = 0x55;
        buf[6] = static_cast<uint8_t>(i & 0xFF);
        buf[7] = static_cast<uint8_t>((i >> 8) & 0xFF);
        fb.beginTestCase();
        fb.updateNoiseBudget(50.0);
        fb.endTestCase(true, buf, sizeof(buf));
    }
    auto hot_a = fb.lookupSeedNoise(seed_a, sizeof(seed_a));
    auto cold_b = fb.lookupSeedNoise(seed_b, sizeof(seed_b));
    check(fb.seedTableSize() == 4096 && hot_a.has_value() && !cold_b.has_value(),
          "FeedbackContext seed_noise_table evicts LRU cold entries while preserving hot seeds");
}

void test_expression_wire_formats() {
    {
        IntExpression ie{-5, 7, BivariateOp::MulY, 2, {3, 0, -2}};
        uint8_t buf[128];
        size_t n = eidolon_expr::encode_int_expression(buf, sizeof(buf), ie);
        IntExpression dec;
        bool ok = eidolon_expr::parse_int_expression(buf, n, dec);
        check(ok && dec.x == -5 && dec.y == 7 && dec.y_op == BivariateOp::MulY &&
                  dec.rot_steps == 2 && dec.coeffs == std::vector<int64_t>({3, 0, -2}),
              "IntExpression wire format round-trips negative/zero coeffs, y_op, and rot_steps");
    }
    {
        int32_t d = 2;
        uint8_t raw[4];
        std::memcpy(raw, &d, 4);
        BoolExpression b1, b2;
        eidolon_expr::parse_bool_expression(raw, 4, b1);
        eidolon_expr::parse_bool_expression(raw, 4, b2);
        check(!b1.tree.empty() && b1.tree == b2.tree,
              "Legacy 4-byte boolean seed parses deterministically: " + b1.tree);

        BoolExpression bs{"((1 AND 0) XOR (NOT 0))", BinFhePostOp::Sign, 130};
        uint8_t bbuf[256];
        size_t bn = eidolon_expr::encode_bool_expression(bbuf, sizeof(bbuf), bs);
        BoolExpression bdec;
        bool bok = eidolon_expr::parse_bool_expression(bbuf, bn, bdec);
        check(bok && bdec.tree == bs.tree && bdec.post_op == BinFhePostOp::Sign && bdec.post_val == 130,
              "Structured BoolExpression wire format round-trips tree and BinFHE post-op");
    }
    {
        IntExpression too_many_int{0, 0, BivariateOp::None, 0, std::vector<int64_t>(17, 1)};
        uint8_t many_buf[256];
        check(eidolon_expr::encode_int_expression(many_buf, sizeof(many_buf), too_many_int) == 0,
              "encode_int_expression rejects >16 coefficients");

        RealExpression too_many_real{0.0, 0.0, BivariateOp::None, 0, std::vector<double>(17, 1.0)};
        uint8_t many_real_buf[256];
        check(eidolon_expr::encode_real_expression(many_real_buf, sizeof(many_real_buf), too_many_real) == 0,
              "encode_real_expression rejects >16 coefficients");

        BoolExpression parsed;
        bool ok_bad1 = eidolon_expr::parse_formatted_bool_expression("1 | SIGN(abc)", parsed);
        bool ok_bad2 = eidolon_expr::parse_formatted_bool_expression("1 | UNKNOWN(1)", parsed);
        bool ok_bad3 = eidolon_expr::parse_formatted_bool_expression("1 | SIGN(1) trailing", parsed);
        check(!ok_bad1 && !ok_bad2 && !ok_bad3,
              "parse_formatted_bool_expression rejects malformed trailing strings");
    }
}

void test_openfhe_binfhe_operators() {
    NativeExecutor ne;
    FheExecutor fhe("OpenFHE", "TFHE");

    std::vector<BoolExpression> cases = {
        {"((1 AND 0) XOR (NOT 0))", BinFhePostOp::None, 0},
        {"((1 OR 0) NAND (1 XNOR 1))", BinFhePostOp::Sign, 130},
        {"((1 AND 1) OR 0)", BinFhePostOp::Floor, 6},
        {"(NOT 0)", BinFhePostOp::Func, 2},
        {"((1 XOR 0) AND 1)", BinFhePostOp::Decomp, 42},
    };

    for (const auto& be : cases) {
        std::string expr = eidolon_expr::format_bool_expression(be);
        std::string nat = ne.execute_logical_expression(expr);
        std::string s_std = fhe.execute_logical_expression(expr, EvaluationStrategy::STANDARD);
        std::string s_hor = fhe.execute_logical_expression(expr, EvaluationStrategy::HORNER);
        std::string s_fac = fhe.execute_logical_expression(expr, EvaluationStrategy::FACTOR);
        check(s_std == nat && s_hor == nat && s_fac == nat,
              "OpenFHE/BinFHE [" + expr + "] Nat=" + nat + " Std=" + s_std + " Hor=" + s_hor + " Fac=" + s_fac);
    }
}

void test_carbon_regressions() {
    FeedbackContext::getInstance().resetForTests();

    int32_t r_min = eidolon_expr::clamp_rot_steps(std::numeric_limits<int32_t>::min());
    check(r_min >= 0 && r_min < 4, "clamp_rot_steps(INT32_MIN) is UB-free (" + std::to_string(r_min) + ")");

    {
        auto& fb = FeedbackContext::getInstance();
        fb.resetForTests();
        Driver drv;
        drv.initialize("SEAL", "CKKS");
        check(!drv.get_plaintext_modulus_from_executor().has_value(),
              "SealAdapter(CKKS)::get_plaintext_modulus() returns std::nullopt");

        RealExpression e1{30.0, 0.0, BivariateOp::None, 0, {1.0, 0.0, 0.0, 0.0}};
        RealExpression e2{30.0, 0.0, BivariateOp::None, 0, {2.0, 0.0, 0.0, 0.0}};
        RealExpression e0{2.0, 0.0, BivariateOp::None, 0, {0.0, 0.0}};
        uint8_t buf[128];
        size_t n1 = eidolon_expr::encode_real_expression(buf, sizeof(buf), e1);
        drv.run(buf, n1);
        size_t n2 = eidolon_expr::encode_real_expression(buf, sizeof(buf), e2);
        drv.run(buf, n2);
        check(fb.getConfirmedBugs() == 0,
              "SEAL/CKKS x^3=27000 and 2x^3=54000 produce 0 false-positive confirmed bugs");

        size_t n0 = eidolon_expr::encode_real_expression(buf, sizeof(buf), e0);
        drv.run(buf, n0);
        check(fb.getLastRegion() != NoiseRegion::Overflow,
              "SEAL/CKKS all-zero polynomial {0.0, 0.0} after overflow does not reuse stale Overflow region");

        uint64_t sic_before_nan = fb.getSIC();
        RealExpression e_nan{std::numeric_limits<double>::quiet_NaN(), 0.0, BivariateOp::None, 0, {1.0, 2.0}};
        size_t n_nan = eidolon_expr::encode_real_expression(buf, sizeof(buf), e_nan);
        drv.run(buf, n_nan);
        check(fb.getSIC() == sic_before_nan,
              "Non-finite CKKS input does not increment SIC (matches Sec 6.2 definition)");

        RealExpression e_huge{1e150, 0.0, BivariateOp::None, 0, {1.0, 2.0}};
        size_t n_huge = eidolon_expr::encode_real_expression(buf, sizeof(buf), e_huge);
        drv.run(buf, n_huge);
        check(fb.getSIC() == sic_before_nan,
              "Out-of-range (>1e100) CKKS input does not increment SIC (matches baseline boundary)");

        RealExpression e_wrap{1e16, 0.0, BivariateOp::None, 0, {1.0, 0.0, 0.0}};
        size_t n_wrap = eidolon_expr::encode_real_expression(buf, sizeof(buf), e_wrap);
        drv.run(buf, n_wrap);
        check(fb.getConfirmedBugs() == 0,
              "SEAL/CKKS high-chain-index modular wraparound (1e16^2) produces 0 false-positive confirmed bugs");
    }

    {
        FheExecutor fhe("HELib", "CKKS");
        RealExpression e_nan{2.0, 0.0, BivariateOp::None, 0, {std::numeric_limits<double>::quiet_NaN(), 1.0}};
        RealExpression e_inf{std::numeric_limits<double>::infinity(), 0.0, BivariateOp::None, 0, {1.0, 1.0}};
        std::string r1 = fhe.execute(e_nan, EvaluationStrategy::STANDARD);
        std::string r2 = fhe.execute(e_inf, EvaluationStrategy::HORNER);
        check(r1.rfind("ERROR_", 0) == 0 && r2.rfind("ERROR_", 0) == 0,
              "HELib/CKKS handles NaN/Inf cleanly without NTL SIGABRT");
    }

    {
        auto& fb = FeedbackContext::getInstance();
        fb.resetForTests();
        FheExecutor fhe("OpenFHE", "BGV");
        int zero_budget_count = 0;
        for (int c0 = 1; c0 <= 10; ++c0) {
            IntExpression ovf{2, 3, BivariateOp::MulY, 0, {c0, 2, 1}};
            fb.beginTestCase();
            (void)fhe.execute(ovf, EvaluationStrategy::STANDARD);
            auto eta = fb.getCurrentCaseMinNoise();
            fb.endTestCase(false);
            if (eta.has_value() && *eta == 0.0) ++zero_budget_count;
        }
        check(zero_budget_count == 10,
              "OpenFHE/BGV depth-3 overflow reports 0.0 noise budget on 10/10 cases (got " +
                  std::to_string(zero_budget_count) + "/10)");
    }

    {
        const int64_t imin = std::numeric_limits<int64_t>::min();
        auto f_min1 = factor_int_polynomial({1, imin, 0});
        auto f_min2 = factor_int_polynomial({-1, imin, -1});
        auto f_min3 = factor_int_polynomial({imin, 0, imin});
        check(f_min1.scale != 0 && f_min2.scale == 1 && f_min3.scale == 1,
              "factor_int_polynomial handles INT64_MIN coefficients without signed negation UB");

        BoolExpression bad_pipe{"1 | SIGN(130)", BinFhePostOp::Floor, 6};
        uint8_t pipe_buf[64];
        size_t pipe_len = eidolon_expr::encode_bool_expression(pipe_buf, sizeof(pipe_buf), bad_pipe);
        BoolExpression pipe_out;
        check(pipe_len > 0 && !eidolon_expr::parse_bool_expression(pipe_buf, pipe_len, pipe_out),
              "parse_bool_expression rejects embedded '|' delimiter in boolean tree");

        FheExecutor ofhe_ckks("OpenFHE", "CKKS");
        RealExpression huge_ckks{1e308, 1e308, BivariateOp::AddY, 0, {1e308, 1e308}};
        std::string r_huge = ofhe_ckks.execute(huge_ckks, EvaluationStrategy::STANDARD);
        check(r_huge.rfind("ERROR_", 0) == 0,
              "OpenFHE/CKKS rejects 1e308 scalar fast without overflowing scaling factor");

        namespace fs = std::filesystem;
        fs::path sic_stats = fs::temp_directory_path() / "eidolon_sic_limit_test.json";
        std::error_code rm_ec;
        fs::remove(sic_stats, rm_ec);
        pid_t pid = fork();
        if (pid == 0) {
            auto& child_fb = FeedbackContext::getInstance();
            child_fb.resetForTests();
            child_fb.setRunMetadata("SEAL", "BFV", "noise_aware", 0.10, 0.80);
            child_fb.setStatsFile(sic_stats.string());
            child_fb.setSICLimit(1);
            Driver child_drv;
            child_drv.initialize("SEAL", "BFV");
            IntExpression one_expr{3, 0, BivariateOp::None, 0, {2, 1}};
            uint8_t sbuf[64];
            size_t sn = eidolon_expr::encode_int_expression(sbuf, sizeof(sbuf), one_expr);
            child_drv.run(sbuf, sn);
            std::_Exit(99);
        } else if (pid > 0) {
            int wstatus = 0;
            waitpid(pid, &wstatus, 0);
            std::ifstream sifs(sic_stats);
            std::string sjson((std::istreambuf_iterator<char>(sifs)), std::istreambuf_iterator<char>());
            fs::remove(sic_stats, rm_ec);
            check(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0 &&
                      sjson.find("\"sic\": 1") != std::string::npos,
                  "SIC_LIMIT exits cleanly with status 0 and flushes stats.json");
        } else {
            check(false, "fork() failed for SIC_LIMIT test");
        }
    }
}

void test_mwe_generation() {
    namespace fs = std::filesystem;
    fs::path tmp_dir = fs::temp_directory_path() / "eidolon_mwe_test";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);

    IntExpression ie{2, -3, BivariateOp::MulY, 2, {3, -2}};
    RealExpression re{2.0, -1.5, BivariateOp::AddY, 2, {1.0, 2.0, 1.0}};
    RealExpression re_seal_cubic{2.0, 1.5, BivariateOp::MulY, 0, {1.0, 0.0, 0.0, 1.0}};
    std::map<std::string, std::string> res = {{"Native", "-12"}, {"Standard", "-11"}, {"Horner", "-11"}};

    std::string p_seal_bgv = eidolon_mwe::generate_int_mwe("SEAL", "BGV", ie, 65537, res, tmp_dir.string());
    std::string p_ofhe_int = eidolon_mwe::generate_int_mwe("OpenFHE", "BFV", ie, 65537, res, tmp_dir.string());
    std::string p_helib_int = eidolon_mwe::generate_int_mwe("HELib", "BGV", ie, 4999, res, tmp_dir.string());
    std::string p_seal_ckks = eidolon_mwe::generate_real_mwe("SEAL", "CKKS", re_seal_cubic,
        {{"Native", "13.5"}, {"Horner", "5.0"}}, tmp_dir.string());
    std::string p_ofhe_ckks = eidolon_mwe::generate_real_mwe("OpenFHE", "CKKS", re,
        {{"Native", "7.5"}, {"Horner", "-1.0"}}, tmp_dir.string());
    std::string p_helib_ckks = eidolon_mwe::generate_real_mwe("HELib", "CKKS", re,
        {{"Native", "7.5"}, {"Horner", "5.0"}}, tmp_dir.string());
    std::string p_ofhe_bool = eidolon_mwe::generate_bool_mwe("OpenFHE", "TFHE",
        BoolExpression{"((1 XOR 0) AND 1)", BinFhePostOp::Decomp, 42},
        {{"Native", "43"}, {"FHE (Standard)", "0"}}, tmp_dir.string());
    std::string p_ofhe_bug01 = eidolon_mwe::generate_openfhe_ckks_boundary_mwe(
        59, 64, 1.0, 1.0, -1.0, tmp_dir.string());

    std::string p_empty = eidolon_mwe::generate_int_mwe("SEAL", "BFV", IntExpression{}, 1024, res, tmp_dir.string());

    check(fs::is_regular_file(p_seal_bgv) && fs::is_regular_file(p_ofhe_int) &&
              fs::is_regular_file(p_helib_int) && fs::is_regular_file(p_seal_ckks) &&
              fs::is_regular_file(p_ofhe_ckks) && fs::is_regular_file(p_helib_ckks) &&
              fs::is_regular_file(p_ofhe_bool) && fs::is_regular_file(p_ofhe_bug01) &&
              fs::is_regular_file(p_empty),
          "MWE generator emits standalone 3-way C++ files for all libraries + empty-coeffs guard");

    const std::string root = EIDOLON_ROOT_DIR;
    const std::string compiler = EIDOLON_CXX_COMPILER;
    std::string inc_flags =
        " -I\"" + root + "/third_party/install/include/SEAL-4.1\""
        " -I\"" + root + "/third_party/install/include/openfhe\""
        " -I\"" + root + "/third_party/install/include/openfhe/core\""
        " -I\"" + root + "/third_party/install/include/openfhe/pke\""
        " -I\"" + root + "/third_party/install/include/openfhe/binfhe\""
        " -I\"" + root + "/third_party/install/include/openfhe/third-party/include\""
        " -I\"" + root + "/third_party/install/include\"";
    std::string lib_flags = " -L\"" + root + "/third_party/install/lib\" -Wl,-rpath,\"" + root + "/third_party/install/lib\"";
    if (fs::is_directory("/opt/homebrew/include")) {
        inc_flags += " -isystem /opt/homebrew/include";
    }
    if (fs::is_directory("/opt/homebrew/lib")) {
        lib_flags += " -L/opt/homebrew/lib -Wl,-rpath,/opt/homebrew/lib";
    }

    auto syntax_ok = [&](const std::string& path, const std::string& label) {
        std::string cmd = "\"" + compiler + "\" -std=c++17 -fsyntax-only" + inc_flags + " \"" + path + "\" >/dev/null 2>&1";
        check(std::system(cmd.c_str()) == 0, "Generated MWE passes -fsyntax-only: " + label);
    };
    auto compile_and_run = [&](const std::string& src, const std::string& libs,
                               const std::string& expected_substr, int expected_rc,
                               const std::string& label) {
        std::string bin = src + ".bin";
        std::string out_txt = src + ".out";
        std::string build_cmd = "\"" + compiler + "\" -std=c++17 -O1 -pthread -fsanitize=address,undefined" +
                                inc_flags + " \"" + src + "\"" + lib_flags + " " + libs +
                                " -o \"" + bin + "\" >/dev/null 2>&1";
        int brc = std::system(build_cmd.c_str());
        if (brc != 0) {
            check(false, "Generated MWE compile failed: " + label);
            return;
        }
        std::string err_txt = src + ".err";
        std::string run_cmd = "ASAN_OPTIONS=detect_leaks=0 \"" + bin + "\" >\"" + out_txt + "\" 2>\"" + err_txt + "\"";
        int rrc = std::system(run_cmd.c_str());
        int exit_code = WIFEXITED(rrc) ? WEXITSTATUS(rrc) : -1;
        std::ifstream ifs(out_txt);
        std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        std::ifstream efs(err_txt);
        std::string err_line;
        const std::string src_name = fs::path(src).filename().string() + ":";
        bool sanitizer_ok = true;
        while (std::getline(efs, err_line)) {
            if (err_line.find("ERROR: AddressSanitizer") != std::string::npos ||
                (err_line.find(src_name) != std::string::npos && err_line.find("runtime error:") != std::string::npos)) {
                sanitizer_ok = false;
                break;
            }
        }
        check(exit_code == expected_rc && content.find(expected_substr) != std::string::npos && sanitizer_ok,
              "Compiled & executed MWE [" + label + "] rc=" + std::to_string(exit_code) + " out=" + content);
    };

    syntax_ok(p_helib_int, "HELib/BGV");
    syntax_ok(p_helib_ckks, "HELib/CKKS");
    syntax_ok(p_empty, "SEAL/BFV empty-coeffs");

    compile_and_run(p_seal_bgv, "-lseal-4.1", "Standard=-12 Horner=-12 Factored=-12", 0, "SEAL/BGV rot=2");
    compile_and_run(p_seal_ckks, "-lseal-4.1", "Native=13.5", 0, "SEAL/CKKS monic-cubic*y");
    compile_and_run(p_ofhe_int, "-lOPENFHEpke_static -lOPENFHEbinfhe_static -lOPENFHEcore_static", "Standard=-12 Horner=-12 Factored=-12", 0, "OpenFHE/BFV rot=2");
    compile_and_run(p_ofhe_ckks, "-lOPENFHEpke_static -lOPENFHEbinfhe_static -lOPENFHEcore_static", "Native=7.5", 0, "OpenFHE/CKKS rot=2");
    compile_and_run(p_ofhe_bool, "-lOPENFHEbinfhe_static -lOPENFHEcore_static", "Standard=43 Horner=43 Factored=43", 0, "OpenFHE/BinFHE+Decomp");
    compile_and_run(p_ofhe_bug01, "-lOPENFHEpke_static -lOPENFHEbinfhe_static -lOPENFHEcore_static", "Got=-1", 1, "OpenFHE/CKKS CVE-2024-50669");

    std::string p_unknown = eidolon_mwe::generate_int_mwe("UnknownLib", "BGV", ie, 65537, res, tmp_dir.string());
    check(p_unknown.empty(), "generate_int_mwe rejects unknown library name");

    std::map<std::string, std::string> res_with_newline = {{"Native", "line1\n#error injected"}, {"Standard", "ok"}};
    std::string p_newline = eidolon_mwe::generate_int_mwe("OpenFHE", "BFV", ie, 65537, res_with_newline, tmp_dir.string());
    check(!p_newline.empty() && fs::is_regular_file(p_newline), "generate_int_mwe escapes newline in results");
    syntax_ok(p_newline, "MWE with newline in results");

    IntExpression ie_min{std::numeric_limits<int64_t>::min(), 0, BivariateOp::None, 0, {std::numeric_limits<int64_t>::min(), 1}};
    std::string p_min = eidolon_mwe::generate_int_mwe("SEAL", "BGV", ie_min, 65537, res, tmp_dir.string());
    check(!p_min.empty() && fs::is_regular_file(p_min), "generate_int_mwe formats INT64_MIN safely");
    syntax_ok(p_min, "MWE with INT64_MIN");

    std::string p_sanitized_mode = eidolon_mwe::generate_int_mwe("OpenFHE", "../../BFV", ie, 65537, res, tmp_dir.string());
    check(!p_sanitized_mode.empty() && fs::is_regular_file(p_sanitized_mode) &&
              fs::path(p_sanitized_mode).parent_path() == tmp_dir,
          "generate_int_mwe sanitizes mode path traversal tokens");
    syntax_ok(p_sanitized_mode, "MWE with sanitized mode name");

    RealExpression re_leading_zero{2.0, 0.0, BivariateOp::None, 0, {0.0, 2.0, 1.0}};
    std::string p_seal_lead0 = eidolon_mwe::generate_real_mwe("SEAL", "CKKS", re_leading_zero,
        {{"Native", "5.0"}, {"Horner", "5.0"}}, tmp_dir.string());
    compile_and_run(p_seal_lead0, "-lseal-4.1", "Native=5", 0, "SEAL/CKKS leading-zero trimmed");

    RealExpression re_inf_native{1e100, 0.0, BivariateOp::None, 0, {1.0, 0.0, 0.0, 0.0, 0.0}};
    std::string p_seal_inf = eidolon_mwe::generate_real_mwe("SEAL", "CKKS", re_inf_native,
        {{"Native", "inf"}, {"Horner", "0"}}, tmp_dir.string());
    syntax_ok(p_seal_inf, "SEAL/CKKS MWE with infinite native_expected");

    fs::remove_all(tmp_dir, ec);
}

}

int main() {
    eidolon_silence_helib_log();
    std::cout << std::unitbuf;
    std::cout << "=== Eidolon Core Mechanism Tests ===\n";
    test_native_executor_overflow_free();
    test_equivalence_factorization();
    test_feedback_regions_and_boundary_pool();
    test_per_seed_noise_binding();
    test_expression_wire_formats();
    test_oracle_deduplication();

    const std::vector<IntExpression> int_ext_rot = {
        {-3, 0, BivariateOp::None, 0, {3, -2}},
        {4, 0, BivariateOp::None, 0, {1, 0, 1}},
        {-3, 5, BivariateOp::AddY, 0, {1, -1}},
        {2, -3, BivariateOp::MulY, 2, {3, -2}},
    };
    const std::vector<IntExpression> int_ext_norot = {
        {-3, 0, BivariateOp::None, 0, {3, -2}},
        {4, 0, BivariateOp::None, 0, {1, 0, 1}},
        {-3, 5, BivariateOp::MulY, 0, {2, -1}},
    };
    const std::vector<RealExpression> real_ext_rot = {
        {2.0, -1.5, BivariateOp::AddY, 2, {1.0, 2.0, 1.0}},
    };

    test_adapter_int("SEAL", "BFV", {
        {3, {2, 1}}, {2, {1, 2, 1}}, {2, {4, 4, 4, 4}}, {4, {3, 2, 5}}, {2, {2, 3, 1, 4, 2}},
    }, int_ext_norot, true);

    test_adapter_int("SEAL", "BGV", {
        {3, {2, 1}}, {2, {1, 2, 1}}, {2, {4, 4, 4, 4}}, {4, {3, 2, 5}}, {2, {2, 3, 1, 4, 2}},
    }, int_ext_rot, true);

    test_adapter_int("OpenFHE", "BFV", {
        {3, {2, 1}}, {2, {1, 2, 1}}, {4, {3, 2, 5}},
    }, int_ext_rot, true);

    test_adapter_int("OpenFHE", "BGV", {
        {3, {2, 1}}, {2, {1, 2, 1}}, {4, {3, 2, 5}},
    }, int_ext_rot, true);

    test_adapter_int("HELib", "BGV", {
        {3, {2, 1}}, {2, {1, 2, 1}}, {2, {4, 4, 4, 4}}, {4, {3, 2, 5}},
    }, int_ext_rot, true);

    test_adapter_real("OpenFHE", {
        {1.5, {2.0, 1.0}}, {2.0, {1.0, 2.0, 1.0}}, {2.0, {4.0, 4.0, 4.0, 4.0}}, {-2.5, {1.5, -2.0, 0.5}},
    }, real_ext_rot);

    test_adapter_real("SEAL", {
        {1.5, {2.0, 1.0}}, {2.0, {1.0, 2.0, 1.0}}, {2.0, {4.0, 4.0, 4.0, 4.0}}, {-2.5, {1.5, -2.0, 0.5}},
    }, real_ext_rot);

    test_adapter_real("HELib", {
        {1.5, {2.0, 1.0}}, {2.0, {1.0, 2.0, 1.0}}, {2.0, {4.0, 4.0, 4.0, 4.0}},
    }, real_ext_rot);

    test_adapter_int("TFHE", "TFHE", {
        {1, {3}}, {3, {1, 2, 1}},
    }, {{-1, 2, BivariateOp::AddY, 0, {3, -2}}}, false);

    test_openfhe_bfv_overflow_not_false_positive();
    test_openfhe_binfhe_operators();
    test_carbon_regressions();
    test_mwe_generation();

    std::error_code log_ec;
    check(!std::filesystem::exists("helib.log", log_ec),
          "No stray helib.log left in working directory after HELib tests");

    std::cout << "\n=== Summary: " << g_failures << " failure(s) ===\n";
    return g_failures == 0 ? 0 : 1;
}
