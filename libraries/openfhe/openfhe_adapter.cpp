#include "openfhe_adapter.h"
#include "equivalence.h"
#include "feedback.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <iostream>
#include <sstream>
#include <stack>
#include <stdexcept>
#include <vector>

namespace {

int64_t sym_mod_openfhe(int64_t v, int64_t p) {
    int64_t r = v % p;
    if (r < 0) r += p;
    if (r > p / 2) r -= p;
    return r;
}

}

OpenfheAdapter::OpenfheAdapter(const std::string& mode)
    : mode(mode), crypto_context(nullptr), is_setup_done(false) {}

OpenfheAdapter::~OpenfheAdapter() = default;

lbcrypto::Plaintext OpenfheAdapter::make_int_broadcast_pt(int64_t val, size_t slots) const {
    return crypto_context->MakePackedPlaintext(std::vector<int64_t>(slots, sym_mod_openfhe(val, 65537)));
}

double OpenfheAdapter::estimate_int_noise_budget_bits(
    const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct) const {
    const auto& cv = ct->GetElements();
    if (cv.empty()) return 0.0;

    lbcrypto::DCRTPoly s = key_pair.secretKey->GetPrivateElement();
    const size_t ct_towers = cv[0].GetNumOfElements();
    const size_t s_towers = s.GetNumOfElements();
    if (s_towers > ct_towers) {
        s.DropLastElements(s_towers - ct_towers);
    }

    lbcrypto::DCRTPoly b = cv[0];
    if (b.GetFormat() != Format::EVALUATION) b.SetFormat(Format::EVALUATION);
    lbcrypto::DCRTPoly s_pow = s;
    if (s_pow.GetFormat() != Format::EVALUATION) s_pow.SetFormat(Format::EVALUATION);

    for (size_t i = 1; i < cv.size(); ++i) {
        lbcrypto::DCRTPoly ci = cv[i];
        if (ci.GetFormat() != Format::EVALUATION) ci.SetFormat(Format::EVALUATION);
        b += ci * s_pow;
        if (i + 1 < cv.size()) s_pow *= s;
    }

    b.SetFormat(Format::COEFFICIENT);
    auto poly = b.CRTInterpolate();
    const auto Q = poly.GetModulus();
    const auto half_Q = Q >> 1;
    const size_t len = poly.GetLength();
    if (len == 0) return 0.0;

    const size_t stride = (len >= 1024) ? (len / 256) : 1;
    if (mode == "BGV") {
        const auto quarter_Q = Q >> 2;
        lbcrypto::BigInteger max_abs(0);
        for (size_t i = 0; i < len; i += stride) {
            auto v = poly[i];
            if (v > half_Q) v = Q - v;
            if (v > max_abs) max_abs = v;
        }
        if (max_abs >= quarter_Q) {
            return 0.0;
        }
        const double limit_bits = static_cast<double>(Q.GetMSB()) - 1.0;
        const double err_bits = (max_abs == lbcrypto::BigInteger(0)) ? 0.0 : static_cast<double>(max_abs.GetMSB());
        return std::max(0.0, limit_bits - err_bits);
    }

    const lbcrypto::BigInteger t_big(65537);
    const lbcrypto::BigInteger delta = Q / t_big;
    const lbcrypto::BigInteger half_delta = delta >> 1;
    lbcrypto::BigInteger max_err(0);
    for (size_t i = 0; i < len; i += stride) {
        auto v = poly[i];
        auto m_est = (v * t_big + half_Q) / Q;
        auto expected = (m_est * delta) % Q;
        auto diff = (v >= expected) ? (v - expected) : (Q - (expected - v));
        if (diff > half_Q) diff = Q - diff;
        if (diff > max_err) max_err = diff;
    }
    if (max_err >= half_delta) return 0.0;
    const double limit_bits = static_cast<double>(delta.GetMSB()) - 1.0;
    const double err_bits = (max_err == lbcrypto::BigInteger(0)) ? 0.0 : static_cast<double>(max_err.GetMSB());
    return std::max(0.0, limit_bits - err_bits);
}

lbcrypto::Ciphertext<lbcrypto::DCRTPoly> OpenfheAdapter::eval_int_horner(
    const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct_x,
    const std::vector<int64_t>& coeffs, size_t slots) const {
    auto trimmed = trim_leading_zeros(coeffs);
    auto ct_res = crypto_context->Encrypt(key_pair.publicKey, make_int_broadcast_pt(trimmed[0], slots));
    for (size_t i = 1; i < trimmed.size(); ++i) {
        ct_res = crypto_context->EvalMult(ct_res, ct_x);
        int64_t ci = sym_mod_openfhe(trimmed[i], 65537);
        if (ci != 0) {
            ct_res = crypto_context->EvalAdd(ct_res, make_int_broadcast_pt(ci, slots));
        }
    }
    return ct_res;
}

lbcrypto::Ciphertext<lbcrypto::DCRTPoly> OpenfheAdapter::eval_real_horner(
    const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct_x,
    const std::vector<double>& coeffs, size_t slots) const {
    auto trimmed = trim_leading_zeros(coeffs);
    if (trimmed.size() == 1) {
        auto ptxt_c0 = crypto_context->MakeCKKSPackedPlaintext(std::vector<double>(slots, trimmed[0]));
        return crypto_context->Encrypt(key_pair.publicKey, ptxt_c0);
    }
    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ct_res = ct_x;
    if (std::abs(trimmed[0] - 1.0) > 1e-12) {
        ct_res = crypto_context->EvalMult(ct_res, trimmed[0]);
        ct_res = crypto_context->Rescale(ct_res);
    }
    if (trimmed[1] != 0.0) {
        ct_res = crypto_context->EvalAdd(ct_res, trimmed[1]);
    }
    for (size_t i = 2; i < trimmed.size(); ++i) {
        ct_res = crypto_context->EvalMult(ct_res, ct_x);
        ct_res = crypto_context->Rescale(ct_res);
        if (trimmed[i] != 0.0) {
            ct_res = crypto_context->EvalAdd(ct_res, trimmed[i]);
        }
    }
    return ct_res;
}

void OpenfheAdapter::setup() {
    std::cout << "  -> [OpenFheAdapter] Performing one-time setup for mode: " << this->mode << std::endl;

    if (this->mode == "TFHE") {
        bin_fhe_context = lbcrypto::BinFHEContext();
        lbcrypto::BINFHE_PARAMSET pset = lbcrypto::STD128;
        if (const char* env_p = std::getenv("EIDOLON_BINFHE_PARAMSET")) {
            if (std::string(env_p) == "TOY") pset = lbcrypto::TOY;
        }
        std::cout << "    -> Generating BinFHE context ("
                  << (pset == lbcrypto::TOY ? "TOY" : "STD128") << ", GINX)..." << std::endl;
        bin_fhe_context.GenerateBinFHEContext(pset, lbcrypto::GINX);
        bin_fhe_sk = bin_fhe_context.KeyGen();
        bin_fhe_context.BTKeyGen(bin_fhe_sk);
        std::cout << "    -> BinFHE bootstrapping key generation complete." << std::endl;

    } else if (this->mode == "BFV" || this->mode == "BGV" || this->mode == "CKKS") {
        if (this->mode == "BFV") {
            lbcrypto::CCParams<lbcrypto::CryptoContextBFVRNS> parameters;
            parameters.SetPlaintextModulus(65537);
            parameters.SetMultiplicativeDepth(2);
            crypto_context = lbcrypto::GenCryptoContext(parameters);
        } else if (this->mode == "BGV") {
            lbcrypto::CCParams<lbcrypto::CryptoContextBGVRNS> parameters;
            parameters.SetPlaintextModulus(65537);
            parameters.SetMultiplicativeDepth(2);
            crypto_context = lbcrypto::GenCryptoContext(parameters);
        } else if (this->mode == "CKKS") {
            lbcrypto::CCParams<lbcrypto::CryptoContextCKKSRNS> parameters;
            parameters.SetMultiplicativeDepth(4);
            parameters.SetScalingModSize(50);
            parameters.SetBatchSize(8);
            crypto_context = lbcrypto::GenCryptoContext(parameters);
        }

        crypto_context->Enable(lbcrypto::PKE);
        crypto_context->Enable(lbcrypto::KEYSWITCH);
        crypto_context->Enable(lbcrypto::LEVELEDSHE);

        key_pair = crypto_context->KeyGen();
        crypto_context->EvalMultKeyGen(key_pair.secretKey);
        crypto_context->EvalRotateKeyGen(key_pair.secretKey, {1, 2, 3});

        if (this->mode == "BFV" || this->mode == "BGV") {
            auto fresh_pt = crypto_context->MakePackedPlaintext({1});
            auto fresh_ct = crypto_context->Encrypt(key_pair.publicKey, fresh_pt);
            FeedbackContext::getInstance().setInitialNoiseBudget(estimate_int_noise_budget_bits(fresh_ct));
        } else if (this->mode == "CKKS") {
            auto fresh_pt = crypto_context->MakeCKKSPackedPlaintext(std::vector<double>{1.0});
            auto fresh_ct = crypto_context->Encrypt(key_pair.publicKey, fresh_pt);
            lbcrypto::Plaintext fresh_dec;
            crypto_context->Decrypt(key_pair.secretKey, fresh_ct, &fresh_dec);
            double init_prec = fresh_dec->GetLogPrecision();
            if (std::isfinite(init_prec) && init_prec > 0.0) {
                FeedbackContext::getInstance().setInitialNoiseBudget(init_prec);
            }
        }
    } else {
        throw std::runtime_error("Unsupported OpenFHE mode in adapter: " + this->mode);
    }

    is_setup_done = true;
    std::cout << "  -> [OpenFheAdapter] Setup complete." << std::endl;
}

std::string OpenfheAdapter::evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs,
                                                EvaluationStrategy strategy) {
    IntExpression expr;
    expr.x = input_x;
    expr.coeffs = coeffs;
    return evaluate_int_expression(expr, strategy);
}

std::string OpenfheAdapter::evaluate_int_expression(const IntExpression& expr,
                                                    EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (mode != "BFV" && mode != "BGV") return "ERROR_INVALID_MODE_FOR_INT";
    if (expr.coeffs.empty()) return "0";

    try {
        const int32_t rot = eidolon_expr::clamp_rot_steps(expr.rot_steps);
        const size_t slots = (rot > 0) ? 8u : 1u;

        std::vector<int64_t> x_vec(slots, 0);
        x_vec[static_cast<size_t>(rot)] = sym_mod_openfhe(expr.x, 65537);
        auto ciphertext_x = crypto_context->Encrypt(key_pair.publicKey, crypto_context->MakePackedPlaintext(x_vec));

        lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ciphertext_y;
        if (expr.y_op != BivariateOp::None) {
            std::vector<int64_t> y_vec(slots, 0);
            y_vec[static_cast<size_t>(rot)] = sym_mod_openfhe(expr.y, 65537);
            ciphertext_y = crypto_context->Encrypt(key_pair.publicKey, crypto_context->MakePackedPlaintext(y_vec));
        }

        const bool rotate_before = (rot > 0 && strategy == EvaluationStrategy::HORNER);
        const bool rotate_after = (rot > 0 && strategy != EvaluationStrategy::HORNER);
        if (rotate_before) {
            ciphertext_x = crypto_context->EvalRotate(ciphertext_x, rot);
            if (expr.y_op != BivariateOp::None) {
                ciphertext_y = crypto_context->EvalRotate(ciphertext_y, rot);
            }
        }

        lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ct_result;
        bool y_applied = (expr.y_op == BivariateOp::None);

        switch (strategy) {
            case EvaluationStrategy::HORNER: {
                ct_result = eval_int_horner(ciphertext_x, expr.coeffs, slots);
                break;
            }
            case EvaluationStrategy::STANDARD: {
                size_t degree = expr.coeffs.size() - 1;
                ct_result = crypto_context->Encrypt(key_pair.publicKey,
                                                    make_int_broadcast_pt(expr.coeffs.back(), slots));
                if (degree > 0) {
                    auto ct_x_power = ciphertext_x;
                    for (int i = static_cast<int>(degree) - 1; i >= 0; --i) {
                        int64_t ci = sym_mod_openfhe(expr.coeffs[i], 65537);
                        if (ci != 0) {
                            auto term = crypto_context->EvalMult(make_int_broadcast_pt(ci, slots), ct_x_power);
                            ct_result = crypto_context->EvalAdd(ct_result, term);
                        }
                        if (i > 0) {
                            ct_x_power = crypto_context->EvalMult(ct_x_power, ciphertext_x);
                        }
                    }
                }
                break;
            }
            case EvaluationStrategy::FACTOR: {
                FactoredIntPoly f = factor_int_polynomial(expr.coeffs);
                if (f.has_algebraic_factors()) {
                    std::vector<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>> factors;
                    factors.reserve(f.linear_roots.size() + 2);
                    for (int64_t r : f.linear_roots) {
                        int64_t nr = sym_mod_openfhe(-r, 65537);
                        factors.push_back(nr == 0 ? ciphertext_x
                                                  : crypto_context->EvalAdd(ciphertext_x, make_int_broadcast_pt(nr, slots)));
                    }
                    if (!(f.remainder.size() == 1 && f.remainder[0] == 1)) {
                        factors.push_back(eval_int_horner(ciphertext_x, f.remainder, slots));
                    }
                    if (expr.y_op == BivariateOp::MulY) {
                        factors.push_back(ciphertext_y);
                        y_applied = true;
                    }
                    while (factors.size() > 1) {
                        std::vector<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>> next;
                        for (size_t i = 0; i + 1 < factors.size(); i += 2) {
                            next.push_back(crypto_context->EvalMult(factors[i], factors[i + 1]));
                        }
                        if (factors.size() % 2 == 1) next.push_back(factors.back());
                        factors = std::move(next);
                    }
                    ct_result = factors[0];
                    int64_t sc = sym_mod_openfhe(f.scale, 65537);
                    if (sc == 0) {
                        ct_result = crypto_context->Encrypt(key_pair.publicKey, make_int_broadcast_pt(0, slots));
                    } else if (sc != 1) {
                        ct_result = crypto_context->EvalMult(ct_result, make_int_broadcast_pt(sc, slots));
                    }
                } else {
                    auto ct_x2 = crypto_context->EvalSquare(ciphertext_x);
                    ct_result = eval_int_horner(ct_x2, f.even_in_x2, slots);
                    if (expr.y_op == BivariateOp::AddY) {
                        ct_result = crypto_context->EvalAdd(ct_result, ciphertext_y);
                        y_applied = true;
                    }
                    if (!f.odd_in_x2.empty()) {
                        auto ct_odd = eval_int_horner(ct_x2, f.odd_in_x2, slots);
                        ct_odd = crypto_context->EvalMult(ct_odd, ciphertext_x);
                        ct_result = crypto_context->EvalAdd(ct_result, ct_odd);
                    }
                }
                break;
            }
            default:
                return "ERROR_OPENFHE_UNSUPPORTED_STRATEGY";
        }

        if (!y_applied) {
            if (expr.y_op == BivariateOp::AddY) {
                ct_result = crypto_context->EvalAdd(ct_result, ciphertext_y);
            } else if (expr.y_op == BivariateOp::MulY) {
                ct_result = crypto_context->EvalMult(ct_result, ciphertext_y);
            }
        }

        if (rotate_after) {
            ct_result = crypto_context->EvalRotate(ct_result, rot);
        }

        double residual_bits = estimate_int_noise_budget_bits(ct_result);
        FeedbackContext::getInstance().updateNoiseBudget(residual_bits);

        lbcrypto::Plaintext plaintext_result;
        crypto_context->Decrypt(key_pair.secretKey, ct_result, &plaintext_result);
        plaintext_result->SetLength(1);
        return std::to_string(plaintext_result->GetPackedValue()[0]);

    } catch (const std::exception& e) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_" + mode + "_EXCEPTION: " + std::string(e.what());
    }
}

std::string OpenfheAdapter::evaluate_polynomial(double input_x, const std::vector<double>& coeffs,
                                                EvaluationStrategy strategy) {
    RealExpression expr;
    expr.x = input_x;
    expr.coeffs = coeffs;
    return evaluate_real_expression(expr, strategy);
}

std::string OpenfheAdapter::evaluate_real_expression(const RealExpression& expr,
                                                     EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (mode != "CKKS") return "ERROR_INVALID_MODE_FOR_DOUBLE";
    if (expr.coeffs.empty()) return "0.0";
    if (!std::isfinite(expr.x) || !std::isfinite(expr.y) ||
        std::abs(expr.x) > 1e100 || std::abs(expr.y) > 1e100 ||
        std::any_of(expr.coeffs.begin(), expr.coeffs.end(),
                    [](double c) { return !std::isfinite(c) || std::abs(c) > 1e100; })) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_OPENFHE_CKKS_NON_FINITE";
    }

    try {
        const int32_t rot = eidolon_expr::clamp_rot_steps(expr.rot_steps);
        const size_t slots = (rot > 0) ? 8u : 1u;

        std::vector<double> x_vec(slots, 0.0);
        x_vec[static_cast<size_t>(rot)] = expr.x;
        auto ciphertext_x = crypto_context->Encrypt(key_pair.publicKey,
                                                    crypto_context->MakeCKKSPackedPlaintext(x_vec));

        lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ciphertext_y;
        if (expr.y_op != BivariateOp::None) {
            std::vector<double> y_vec(slots, 0.0);
            y_vec[static_cast<size_t>(rot)] = expr.y;
            ciphertext_y = crypto_context->Encrypt(key_pair.publicKey,
                                                   crypto_context->MakeCKKSPackedPlaintext(y_vec));
        }

        const bool rotate_before = (rot > 0 && strategy == EvaluationStrategy::HORNER);
        const bool rotate_after = (rot > 0 && strategy != EvaluationStrategy::HORNER);
        if (rotate_before) {
            ciphertext_x = crypto_context->EvalRotate(ciphertext_x, rot);
            if (expr.y_op != BivariateOp::None) {
                ciphertext_y = crypto_context->EvalRotate(ciphertext_y, rot);
            }
        }

        lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ct_result;
        bool y_applied = (expr.y_op == BivariateOp::None);

        switch (strategy) {
            case EvaluationStrategy::HORNER: {
                ct_result = eval_real_horner(ciphertext_x, expr.coeffs, slots);
                break;
            }
            case EvaluationStrategy::STANDARD: {
                size_t degree = expr.coeffs.size() - 1;
                if (degree == 0) {
                    auto ptxt_c0 = crypto_context->MakeCKKSPackedPlaintext(std::vector<double>(slots, expr.coeffs[0]));
                    ct_result = crypto_context->Encrypt(key_pair.publicKey, ptxt_c0);
                    break;
                }
                bool has_result = false;
                auto ct_x_power = ciphertext_x;
                for (int i = static_cast<int>(degree) - 1; i >= 0; --i) {
                    if (expr.coeffs[i] != 0.0) {
                        auto term = crypto_context->EvalMult(ct_x_power, expr.coeffs[i]);
                        term = crypto_context->Rescale(term);
                        if (!has_result) {
                            ct_result = term;
                            has_result = true;
                        } else {
                            ct_result = crypto_context->EvalAdd(ct_result, term);
                        }
                    }
                    if (i > 0) {
                        ct_x_power = crypto_context->EvalMult(ct_x_power, ciphertext_x);
                        ct_x_power = crypto_context->Rescale(ct_x_power);
                    }
                }
                if (!has_result) {
                    auto ptxt_back = crypto_context->MakeCKKSPackedPlaintext(std::vector<double>(slots, expr.coeffs.back()));
                    ct_result = crypto_context->Encrypt(key_pair.publicKey, ptxt_back);
                } else if (expr.coeffs.back() != 0.0) {
                    ct_result = crypto_context->EvalAdd(ct_result, expr.coeffs.back());
                }
                break;
            }
            case EvaluationStrategy::FACTOR: {
                FactoredRealPoly f = factor_real_polynomial(expr.coeffs);
                if (f.has_algebraic_factors()) {
                    std::vector<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>> factors;
                    factors.reserve(f.linear_roots.size() + 2);
                    bool scale_applied = (std::abs(f.scale - 1.0) <= 1e-12);
                    for (double r : f.linear_roots) {
                        auto fac = (r == 0.0) ? ciphertext_x : crypto_context->EvalAdd(ciphertext_x, -r);
                        if (!scale_applied) {
                            fac = crypto_context->Rescale(crypto_context->EvalMult(fac, f.scale));
                            scale_applied = true;
                        }
                        factors.push_back(std::move(fac));
                    }
                    if (!(f.remainder.size() == 1 && std::abs(f.remainder[0] - 1.0) < 1e-12)) {
                        factors.push_back(eval_real_horner(ciphertext_x, f.remainder, slots));
                    }
                    if (expr.y_op == BivariateOp::MulY) {
                        factors.push_back(ciphertext_y);
                        y_applied = true;
                    }
                    while (factors.size() > 1) {
                        std::vector<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>> next;
                        for (size_t i = 0; i + 1 < factors.size(); i += 2) {
                            auto prod = crypto_context->EvalMult(factors[i], factors[i + 1]);
                            prod = crypto_context->Rescale(prod);
                            next.push_back(std::move(prod));
                        }
                        if (factors.size() % 2 == 1) next.push_back(std::move(factors.back()));
                        factors = std::move(next);
                    }
                    ct_result = factors[0];
                    if (!scale_applied) {
                        ct_result = crypto_context->Rescale(crypto_context->EvalMult(ct_result, f.scale));
                    }
                } else {
                    auto ct_x2 = crypto_context->Rescale(crypto_context->EvalSquare(ciphertext_x));
                    ct_result = eval_real_horner(ct_x2, f.even_in_x2, slots);
                    if (expr.y_op == BivariateOp::AddY) {
                        ct_result = crypto_context->EvalAdd(ct_result, ciphertext_y);
                        y_applied = true;
                    }
                    if (!f.odd_in_x2.empty()) {
                        auto ct_odd = eval_real_horner(ct_x2, f.odd_in_x2, slots);
                        ct_odd = crypto_context->Rescale(crypto_context->EvalMult(ct_odd, ciphertext_x));
                        ct_result = crypto_context->EvalAdd(ct_result, ct_odd);
                    }
                }
                break;
            }
            default:
                return "ERROR_OPENFHE_CKKS_UNSUPPORTED_STRATEGY";
        }

        if (!y_applied) {
            if (expr.y_op == BivariateOp::AddY) {
                ct_result = crypto_context->EvalAdd(ct_result, ciphertext_y);
            } else if (expr.y_op == BivariateOp::MulY) {
                ct_result = crypto_context->Rescale(crypto_context->EvalMult(ct_result, ciphertext_y));
            }
        }

        if (rotate_after) {
            ct_result = crypto_context->EvalRotate(ct_result, rot);
        }

        lbcrypto::Plaintext plaintext_result;
        crypto_context->Decrypt(key_pair.secretKey, ct_result, &plaintext_result);
        plaintext_result->SetLength(1);

        double val = plaintext_result->GetRealPackedValue()[0];
        double log_prec = plaintext_result->GetLogPrecision();
        if (!std::isfinite(val) || !std::isfinite(log_prec)) {
            FeedbackContext::getInstance().updateNoiseBudget(0.0);
        } else {
            FeedbackContext::getInstance().updateNoiseBudget(std::max(0.0, log_prec));
        }
        return std::to_string(val);

    } catch (const std::exception& e) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_CKKS_EXCEPTION: " + std::string(e.what());
    }
}

void OpenfheAdapter::ensure_binfhe_large_ctx() {
    if (has_binfhe_large) return;
    bin_fhe_large_ctx = lbcrypto::BinFHEContext();
    bin_fhe_large_ctx.GenerateBinFHEContext(lbcrypto::TOY, false, 17, 0, lbcrypto::GINX, false);
    bin_fhe_large_sk = bin_fhe_large_ctx.KeyGen();
    bin_fhe_large_ctx.BTKeyGen(bin_fhe_large_sk);
    has_binfhe_large = true;
}

void OpenfheAdapter::ensure_binfhe_floor_ctx() {
    if (has_binfhe_floor) return;
    bin_fhe_floor_ctx = lbcrypto::BinFHEContext();
    bin_fhe_floor_ctx.GenerateBinFHEContext(lbcrypto::TOY, false);
    bin_fhe_floor_sk = bin_fhe_floor_ctx.KeyGen();
    bin_fhe_floor_ctx.BTKeyGen(bin_fhe_floor_sk);
    has_binfhe_floor = true;
}

void OpenfheAdapter::ensure_binfhe_func_ctx() {
    if (has_binfhe_func) return;
    bin_fhe_func_ctx = lbcrypto::BinFHEContext();
    bin_fhe_func_ctx.GenerateBinFHEContext(lbcrypto::TOY, true, 12);
    bin_fhe_func_sk = bin_fhe_func_ctx.KeyGen();
    bin_fhe_func_ctx.BTKeyGen(bin_fhe_func_sk);
    has_binfhe_func = true;
}

std::string OpenfheAdapter::eval_bool_tree_fhe(const std::string& tree,
                                               EvaluationStrategy strategy,
                                               int& out_bit) {
    std::stack<std::string> sym;
    std::stack<lbcrypto::LWECiphertext> op;

    for (std::string::size_type i = 0; i < tree.size(); i++) {
        char currentChar = tree[i];
        if (isspace(static_cast<unsigned char>(currentChar)) || currentChar == '(') continue;
        else if (currentChar == '0' || currentChar == '1') op.push(bin_fhe_context.Encrypt(bin_fhe_sk, currentChar - '0'));
        else if (tree.substr(i, 3) == "AND") { sym.push("AND"); i += 2; }
        else if (tree.substr(i, 2) == "OR") { sym.push("OR"); i += 1; }
        else if (tree.substr(i, 4) == "NAND") { sym.push("NAND"); i += 3; }
        else if (tree.substr(i, 3) == "NOR") { sym.push("NOR"); i += 2; }
        else if (tree.substr(i, 4) == "XNOR") { sym.push("XNOR"); i += 3; }
        else if (tree.substr(i, 3) == "XOR") { sym.push("XOR"); i += 2; }
        else if (tree.substr(i, 3) == "NOT") { sym.push("NOT"); i += 2; }
        else if (currentChar == ')') {
            if (sym.empty()) return "ERROR_PARSER_NO_OPERATOR";
            std::string ope = sym.top(); sym.pop();

            if (ope == "NOT") {
                if (op.empty()) return "ERROR_PARSER_NO_OPERAND_UNARY";
                auto ct = op.top(); op.pop();
                op.push(bin_fhe_context.EvalNOT(ct));
                continue;
            }

            if (op.size() < 2) return "ERROR_PARSER_NO_OPERAND_BINARY";
            auto ct2 = op.top(); op.pop();
            auto ct1 = op.top(); op.pop();

            if (strategy == EvaluationStrategy::HORNER) {
                if (ope == "AND") {
                    op.push(bin_fhe_context.EvalNOT(bin_fhe_context.EvalBinGate(lbcrypto::NAND, ct1, ct2)));
                } else if (ope == "OR") {
                    op.push(bin_fhe_context.EvalNOT(bin_fhe_context.EvalBinGate(lbcrypto::NOR, ct1, ct2)));
                } else if (ope == "XOR") {
                    auto t1 = bin_fhe_context.EvalBinGate(lbcrypto::AND, ct1, bin_fhe_context.EvalNOT(ct2));
                    auto t2 = bin_fhe_context.EvalBinGate(lbcrypto::AND, bin_fhe_context.EvalNOT(ct1), ct2);
                    op.push(bin_fhe_context.EvalBinGate(lbcrypto::OR, t1, t2));
                } else if (ope == "NAND") op.push(bin_fhe_context.EvalBinGate(lbcrypto::NAND, ct1, ct2));
                else if (ope == "NOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::NOR, ct1, ct2));
                else if (ope == "XNOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::XNOR, ct1, ct2));
                else return "ERROR_PARSER_UNKNOWN_OPERATOR";
            } else if (strategy == EvaluationStrategy::FACTOR) {
                if (ope == "NAND") op.push(bin_fhe_context.EvalNOT(bin_fhe_context.EvalBinGate(lbcrypto::AND, ct1, ct2)));
                else if (ope == "NOR") op.push(bin_fhe_context.EvalNOT(bin_fhe_context.EvalBinGate(lbcrypto::OR, ct1, ct2)));
                else if (ope == "XNOR") {
                    auto term1 = bin_fhe_context.EvalBinGate(lbcrypto::AND, ct1, ct2);
                    auto term2 = bin_fhe_context.EvalBinGate(lbcrypto::AND,
                                                             bin_fhe_context.EvalNOT(ct1),
                                                             bin_fhe_context.EvalNOT(ct2));
                    op.push(bin_fhe_context.EvalBinGate(lbcrypto::OR, term1, term2));
                } else if (ope == "AND") {
                    auto or_neg = bin_fhe_context.EvalBinGate(lbcrypto::OR,
                                                              bin_fhe_context.EvalNOT(ct1),
                                                              bin_fhe_context.EvalNOT(ct2));
                    op.push(bin_fhe_context.EvalNOT(or_neg));
                } else if (ope == "OR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::OR, ct1, ct2));
                else if (ope == "XOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::XOR, ct1, ct2));
                else return "ERROR_PARSER_UNKNOWN_OPERATOR";
            } else {
                if (ope == "AND") op.push(bin_fhe_context.EvalBinGate(lbcrypto::AND, ct1, ct2));
                else if (ope == "OR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::OR, ct1, ct2));
                else if (ope == "XOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::XOR, ct1, ct2));
                else if (ope == "NAND") op.push(bin_fhe_context.EvalBinGate(lbcrypto::NAND, ct1, ct2));
                else if (ope == "NOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::NOR, ct1, ct2));
                else if (ope == "XNOR") op.push(bin_fhe_context.EvalBinGate(lbcrypto::XNOR, ct1, ct2));
                else return "ERROR_PARSER_UNKNOWN_OPERATOR";
            }
        }
    }

    if (op.size() != 1) return "ERROR_PARSER_FINAL_STACK_SIZE_NOT_ONE";
    lbcrypto::LWEPlaintext result_pt = 0;
    bin_fhe_context.Decrypt(bin_fhe_sk, op.top(), &result_pt);
    out_bit = static_cast<int>(result_pt & 1);
    return "";
}

std::string OpenfheAdapter::evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (mode != "TFHE") return "ERROR_INVALID_MODE_FOR_LOGIC_EVAL";
    if (expr.empty()) return "0";

    try {
        BoolExpression parsed;
        if (!eidolon_expr::parse_formatted_bool_expression(expr, parsed)) {
            return "ERROR_TFHE_BOOL_PARSE";
        }

        int bit = 0;
        std::string err = eval_bool_tree_fhe(parsed.tree, strategy, bit);
        if (!err.empty()) return err;

        switch (parsed.post_op) {
            case BinFhePostOp::None:
                return std::to_string(bit);
            case BinFhePostOp::Sign: {
                ensure_binfhe_large_ctx();
                const uint32_t Q = 1u << 17;
                const uint32_t p = 256;
                uint32_t m = ((static_cast<uint32_t>(parsed.post_val) & ~1u) | static_cast<uint32_t>(bit)) % p;
                auto ct = bin_fhe_large_ctx.Encrypt(bin_fhe_large_sk, m, lbcrypto::FRESH, p, Q);
                ct = bin_fhe_large_ctx.EvalSign(ct);
                lbcrypto::LWEPlaintext res = 0;
                bin_fhe_large_ctx.Decrypt(bin_fhe_large_sk, ct, &res, 2);
                return std::to_string(res);
            }
            case BinFhePostOp::Floor: {
                ensure_binfhe_floor_ctx();
                const uint32_t p = 8;
                uint32_t m = ((static_cast<uint32_t>(parsed.post_val) & ~1u) | static_cast<uint32_t>(bit)) % p;
                auto ct = bin_fhe_floor_ctx.Encrypt(bin_fhe_floor_sk, m, lbcrypto::FRESH, p);
                auto ct_floor = bin_fhe_floor_ctx.EvalFloor(ct, 1);
                lbcrypto::LWEPlaintext res = 0;
                bin_fhe_floor_ctx.Decrypt(bin_fhe_floor_sk, ct_floor, &res, p / 2);
                return std::to_string(res);
            }
            case BinFhePostOp::Func: {
                ensure_binfhe_func_ctx();
                const uint32_t p = 4;
                auto fp = [](lbcrypto::NativeInteger m, lbcrypto::NativeInteger p1) -> lbcrypto::NativeInteger {
                    if (m < p1) return (m * m * m) % p1;
                    lbcrypto::NativeInteger d = m - p1 / 2;
                    return (d * d * d) % p1;
                };
                auto lut = bin_fhe_func_ctx.GenerateLUTviaFunction(fp, p);
                uint32_t m = ((static_cast<uint32_t>(parsed.post_val) & ~1u) | static_cast<uint32_t>(bit)) % p;
                auto ct = bin_fhe_func_ctx.Encrypt(bin_fhe_func_sk, m, lbcrypto::FRESH, p);
                auto ct_out = bin_fhe_func_ctx.EvalFunc(ct, lut);
                lbcrypto::LWEPlaintext res = 0;
                bin_fhe_func_ctx.Decrypt(bin_fhe_func_sk, ct_out, &res, p);
                return std::to_string(res);
            }
            case BinFhePostOp::Decomp: {
                ensure_binfhe_large_ctx();
                const uint32_t Q = 1u << 17;
                const uint64_t base = bin_fhe_large_ctx.GetMaxPlaintextSpace().ConvertToInt();
                const uint64_t P = base * 32;
                uint64_t m = ((static_cast<uint64_t>(parsed.post_val) & ~1ULL) | static_cast<uint64_t>(bit)) % P;
                auto ct = bin_fhe_large_ctx.Encrypt(bin_fhe_large_sk, m, lbcrypto::FRESH, P, Q);
                auto digits = bin_fhe_large_ctx.EvalDecomp(ct);
                uint64_t reconstructed = 0;
                uint64_t mult = 1;
                uint64_t cur_p = base;
                for (size_t i = 0; i < digits.size(); ++i) {
                    if (i == digits.size() - 1) {
                        auto logp = lbcrypto::GetMSB(P - 1) % lbcrypto::GetMSB(base - 1);
                        if (logp > 0) cur_p = 1ULL << logp;
                    }
                    lbcrypto::LWEPlaintext d = 0;
                    bin_fhe_large_ctx.Decrypt(bin_fhe_large_sk, digits[i], &d, cur_p);
                    reconstructed += static_cast<uint64_t>(d) * mult;
                    mult *= base;
                }
                return std::to_string(reconstructed);
            }
        }
        return std::to_string(bit);

    } catch (const std::exception& e) {
        return "ERROR_TFHE_LOGIC_EXCEPTION: " + std::string(e.what());
    }
}

std::optional<int64_t> OpenfheAdapter::get_plaintext_modulus() const {
    if (this->mode == "BFV" || this->mode == "BGV") return 65537;
    if (this->mode == "CKKS") return std::nullopt;
    if (this->mode == "TFHE") return 2;
    return std::nullopt;
}
