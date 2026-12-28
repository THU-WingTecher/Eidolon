#include "helib_adapter.h"
#include "equivalence.h"
#include "feedback.h"

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <helib/EncryptedArray.h>
#include <helib/helib.h>
#include <helib/log.h>
#include <iostream>
#include <stdexcept>
#include <vector>

void eidolon_silence_helib_log() {
    namespace fs = std::filesystem;
    std::error_code ec;
    const bool empty_stray = fs::is_regular_file("helib.log", ec) && !ec &&
                             fs::file_size("helib.log", ec) == 0 && !ec;
    if (fs::exists("/dev/null", ec) && !ec) {
        helib::helog.setLogToFile("/dev/null", false);
    } else {
        helib::helog.setLogToStderr();
    }
    if (empty_stray) {
        fs::remove("helib.log", ec);
    }
}

HelibAdapter::HelibAdapter(const std::string& mode)
    : mode(mode), is_setup_done(false), p_modulus(-1), ckks_precision_scale(0.0) {
    if (mode == "BGV") {
        p_modulus = 4999;
    } else if (mode == "CKKS") {
        ckks_precision_scale = std::pow(2.0, 20);
    }
}

HelibAdapter::~HelibAdapter() = default;

void HelibAdapter::setup() {
    std::cout << "  -> [HELibAdapter] Performing one-time setup for mode: " << this->mode << std::endl;

    try {
        if (this->mode == "BGV") {
            unsigned long p = static_cast<unsigned long>(p_modulus);
            unsigned long m = 8191;
            unsigned long r = 1;
            unsigned long bits = 500;
            unsigned long c = 2;

            std::cout << "    -> [HELibAdapter] Initializing BGV context: m=" << m << ", p=" << p << "..." << std::endl;

            context.reset(helib::ContextBuilder<helib::BGV>()
                              .m(m)
                              .p(p)
                              .r(r)
                              .bits(bits)
                              .c(c)
                              .buildPtr());

            secret_key = std::make_unique<helib::SecKey>(*context);
            secret_key->GenSecKey();
            helib::addSome1DMatrices(*secret_key);
            public_key = secret_key.get();

            helib::Ptxt<helib::BGV> fresh_pt(*context);
            fresh_pt[0] = 1;
            helib::Ctxt fresh_ct(*public_key);
            public_key->Encrypt(fresh_ct, fresh_pt);
            FeedbackContext::getInstance().setInitialNoiseBudget(static_cast<double>(fresh_ct.capacity()));

            std::cout << "  -> [HELibAdapter] BGV context setup complete." << std::endl;

        } else if (this->mode == "CKKS") {
            unsigned long m = 16 * 1024;
            unsigned long bits = 119;
            unsigned long precision = 20;
            unsigned long c = 2;

            std::cout << "    -> [HELibAdapter] Initializing CKKS context: m=" << m
                      << ", bits=" << bits << ", precision=" << precision << ", c=" << c << std::endl;

            context.reset(helib::ContextBuilder<helib::CKKS>()
                              .m(m)
                              .bits(bits)
                              .precision(precision)
                              .c(c)
                              .buildPtr());

            secret_key = std::make_unique<helib::SecKey>(*context);
            secret_key->GenSecKey();
            helib::addSome1DMatrices(*secret_key);
            public_key = secret_key.get();

            long nslots = context->getNSlots();
            std::vector<double> v_init(nslots, 0.0);
            v_init[0] = 1.0;
            helib::PtxtArray fresh_pt(*context, v_init);
            helib::Ctxt fresh_ct(*public_key);
            fresh_pt.encrypt(fresh_ct);
            FeedbackContext::getInstance().setInitialNoiseBudget(static_cast<double>(fresh_ct.capacity()));

            std::cout << "  -> [HELibAdapter] CKKS context setup complete." << std::endl;

        } else {
            throw std::runtime_error("HELib adapter currently only supports BGV and CKKS mode. Received: " + this->mode);
        }
        is_setup_done = true;
    } catch (const std::exception& e) {
        throw std::runtime_error("HELib setup failed for mode " + this->mode + ": " + std::string(e.what()));
    }
}

std::string HelibAdapter::evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs,
                                              EvaluationStrategy strategy) {
    IntExpression expr;
    expr.x = input_x;
    expr.coeffs = coeffs;
    return evaluate_int_expression(expr, strategy);
}

std::string HelibAdapter::evaluate_int_expression(const IntExpression& expr,
                                                  EvaluationStrategy strategy) {
    if (this->mode != "BGV") return "ERROR_INVALID_MODE_FOR_INT";
    if (!is_setup_done || !context || !secret_key || !public_key) {
        return "ERROR_HELIB_BGV_NOT_INITIALIZED_PROPERLY";
    }
    if (expr.coeffs.empty()) return "0";

    try {
        const helib::EncryptedArray& ea = context->getEA();
        long nslots = ea.size();
        const int32_t rot = (nslots > 4) ? eidolon_expr::clamp_rot_steps(expr.rot_steps) : 0;
        const bool rotate_before = (rot > 0 && strategy == EvaluationStrategy::HORNER);
        const bool rotate_after = (rot > 0 && strategy != EvaluationStrategy::HORNER);

        auto encrypt_bgv_broadcast = [&](int64_t val) {
            helib::Ptxt<helib::BGV> pt(*context);
            long p = this->p_modulus;
            long v = static_cast<long>((static_cast<__int128>(val) % p + p) % p);
            for (long i = 0; i < nslots; ++i) pt[i] = v;
            helib::Ctxt ct(*public_key);
            public_key->Encrypt(ct, pt);
            return ct;
        };

        auto encrypt_bgv_at_slot = [&](int64_t val, int32_t slot) {
            helib::Ptxt<helib::BGV> pt(*context);
            long p = this->p_modulus;
            long v = static_cast<long>((static_cast<__int128>(val) % p + p) % p);
            for (long i = 0; i < nslots; ++i) pt[i] = 0;
            pt[slot] = v;
            helib::Ctxt ct(*public_key);
            public_key->Encrypt(ct, pt);
            return ct;
        };

        auto eval_bgv_horner = [&](const helib::Ctxt& ct_x, const std::vector<int64_t>& c) {
            auto trimmed = trim_leading_zeros(c);
            helib::Ctxt res = encrypt_bgv_broadcast(trimmed[0]);
            long p = this->p_modulus;
            for (size_t i = 1; i < trimmed.size(); ++i) {
                res.multiplyBy(ct_x);
                long ci = static_cast<long>((static_cast<__int128>(trimmed[i]) % p + p) % p);
                if (ci != 0) {
                    res.addConstant(NTL::ZZX(ci));
                }
            }
            return res;
        };

        helib::Ctxt ctxt_x = encrypt_bgv_at_slot(expr.x, rot);
        helib::Ctxt ctxt_y(*public_key);
        const bool has_y = (expr.y_op != BivariateOp::None);
        if (has_y) {
            ctxt_y = encrypt_bgv_at_slot(expr.y, rot);
        }

        if (rotate_before) {
            ea.rotate(ctxt_x, -rot);
            if (has_y) ea.rotate(ctxt_y, -rot);
        }

        helib::Ctxt ctxt_res(*public_key);
        bool y_applied = !has_y;

        switch (strategy) {
            case EvaluationStrategy::HORNER: {
                ctxt_res = eval_bgv_horner(ctxt_x, expr.coeffs);
                break;
            }
            case EvaluationStrategy::STANDARD: {
                size_t degree = expr.coeffs.size() - 1;
                ctxt_res = encrypt_bgv_broadcast(expr.coeffs.back());
                long p = this->p_modulus;
                if (degree > 0) {
                    helib::Ctxt ctxt_x_power = ctxt_x;
                    for (int i = static_cast<int>(degree) - 1; i >= 0; --i) {
                        long ci = static_cast<long>((static_cast<__int128>(expr.coeffs[i]) % p + p) % p);
                        if (ci != 0) {
                            helib::Ctxt term = ctxt_x_power;
                            term.multByConstant(NTL::ZZX(ci));
                            ctxt_res += term;
                        }
                        if (i > 0) {
                            ctxt_x_power.multiplyBy(ctxt_x);
                        }
                    }
                }
                break;
            }
            case EvaluationStrategy::FACTOR: {
                FactoredIntPoly f = factor_int_polynomial(expr.coeffs);
                long p = this->p_modulus;
                if (f.has_algebraic_factors()) {
                    std::vector<helib::Ctxt> factors;
                    factors.reserve(f.linear_roots.size() + 2);
                    for (int64_t r : f.linear_roots) {
                        helib::Ctxt fac = ctxt_x;
                        long nr = static_cast<long>((static_cast<__int128>(-r) % p + p) % p);
                        if (nr != 0) {
                            fac.addConstant(NTL::ZZX(nr));
                        }
                        factors.push_back(std::move(fac));
                    }
                    if (!(f.remainder.size() == 1 && f.remainder[0] == 1)) {
                        factors.push_back(eval_bgv_horner(ctxt_x, f.remainder));
                    }
                    if (expr.y_op == BivariateOp::MulY) {
                        factors.push_back(ctxt_y);
                        y_applied = true;
                    }
                    while (factors.size() > 1) {
                        std::vector<helib::Ctxt> next;
                        for (size_t i = 0; i + 1 < factors.size(); i += 2) {
                            helib::Ctxt prod = factors[i];
                            prod.multiplyBy(factors[i + 1]);
                            next.push_back(std::move(prod));
                        }
                        if (factors.size() % 2 == 1) next.push_back(std::move(factors.back()));
                        factors = std::move(next);
                    }
                    ctxt_res = std::move(factors[0]);
                    long sc = static_cast<long>((static_cast<__int128>(f.scale) % p + p) % p);
                    if (sc == 0) {
                        ctxt_res = encrypt_bgv_broadcast(0);
                    } else if (sc != 1) {
                        ctxt_res.multByConstant(NTL::ZZX(sc));
                    }
                } else {
                    helib::Ctxt ctxt_x2 = ctxt_x;
                    ctxt_x2.square();
                    ctxt_res = eval_bgv_horner(ctxt_x2, f.even_in_x2);
                    if (expr.y_op == BivariateOp::AddY) {
                        ctxt_res += ctxt_y;
                        y_applied = true;
                    }
                    if (!f.odd_in_x2.empty()) {
                        helib::Ctxt ct_odd = eval_bgv_horner(ctxt_x2, f.odd_in_x2);
                        ct_odd.multiplyBy(ctxt_x);
                        ctxt_res += ct_odd;
                    }
                }
                break;
            }
            default:
                return "ERROR_HELIB_UNSUPPORTED_STRATEGY";
        }

        if (!y_applied) {
            if (expr.y_op == BivariateOp::AddY) {
                ctxt_res += ctxt_y;
            } else if (expr.y_op == BivariateOp::MulY) {
                ctxt_res.multiplyBy(ctxt_y);
            }
        }

        if (rotate_after) {
            ea.rotate(ctxt_res, -rot);
        }

        long capacity = ctxt_res.capacity();
        FeedbackContext::getInstance().updateNoiseBudget(static_cast<double>(std::max<long>(0, capacity)));

        helib::Ptxt<helib::BGV> ptxt_res(*context);
        secret_key->Decrypt(ptxt_res, ctxt_res);

        int64_t final_result = static_cast<long>(ptxt_res[0]);
        long p = this->p_modulus;
        final_result = (final_result % p + p) % p;
        const int64_t p_half = p / 2;
        if (final_result > p_half) {
            final_result -= p;
        }
        return std::to_string(final_result);

    } catch (const helib::RuntimeError& e) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_HELIB_RUNTIME_EXCEPTION: " + std::string(e.what());
    } catch (const std::exception& e) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_HELIB_EXCEPTION: " + std::string(e.what());
    }
}

std::string HelibAdapter::evaluate_polynomial(double input_x, const std::vector<double>& coeffs,
                                              EvaluationStrategy strategy) {
    RealExpression expr;
    expr.x = input_x;
    expr.coeffs = coeffs;
    return evaluate_real_expression(expr, strategy);
}

std::string HelibAdapter::evaluate_real_expression(const RealExpression& expr,
                                                   EvaluationStrategy strategy) {
    if (this->mode != "CKKS") return "ERROR_INVALID_MODE_FOR_DOUBLE";
    if (!is_setup_done || !context || !secret_key || !public_key) {
        return "ERROR_HELIB_CKKS_NOT_INITIALIZED_PROPERLY";
    }
    if (expr.coeffs.empty()) return "0.0";
    if (!std::isfinite(expr.x) || !std::isfinite(expr.y) ||
        std::abs(expr.x) > 1e100 || std::abs(expr.y) > 1e100 ||
        std::any_of(expr.coeffs.begin(), expr.coeffs.end(),
                    [](double c) { return !std::isfinite(c) || std::abs(c) > 1e100; })) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_HELIB_CKKS_NON_FINITE";
    }

    try {

        long nslots = context->getNSlots();
        const int32_t rot = (nslots > 4) ? eidolon_expr::clamp_rot_steps(expr.rot_steps) : 0;
        const bool rotate_before = (rot > 0 && strategy == EvaluationStrategy::HORNER);
        const bool rotate_after = (rot > 0 && strategy != EvaluationStrategy::HORNER);

        auto make_ckks_pt = [&](double val) {
            return helib::PtxtArray(*context, std::vector<double>(nslots, val));
        };
        auto encrypt_ckks_broadcast = [&](double val) {
            helib::Ctxt ct(*public_key);
            make_ckks_pt(val).encrypt(ct);
            return ct;
        };
        auto encrypt_ckks_at_slot = [&](double val, int32_t slot) {
            std::vector<double> v(nslots, 0.0);
            v[static_cast<size_t>(slot)] = val;
            helib::Ctxt ct(*public_key);
            helib::PtxtArray(*context, v).encrypt(ct);
            return ct;
        };
        auto eval_ckks_horner = [&](const helib::Ctxt& ct_x, const std::vector<double>& c) {
            auto trimmed = trim_leading_zeros(c);
            if (trimmed.size() == 1) {
                return encrypt_ckks_broadcast(trimmed[0]);
            }
            if (trimmed.size() == 3 && std::abs(trimmed[0] - 1.0) < 1e-12 && std::abs(trimmed[1]) < 1e-12) {
                helib::Ctxt res = ct_x;
                res.square();
                if (trimmed[2] != 0.0) res += make_ckks_pt(trimmed[2]);
                return res;
            }
            helib::Ctxt res = ct_x;
            if (std::abs(trimmed[0] - 1.0) > 1e-12) {
                res *= trimmed[0];
            }
            if (trimmed[1] != 0.0) {
                res += make_ckks_pt(trimmed[1]);
            }
            for (size_t i = 2; i < trimmed.size(); ++i) {
                res *= ct_x;
                if (trimmed[i] != 0.0) {
                    res += make_ckks_pt(trimmed[i]);
                }
            }
            return res;
        };

        helib::Ctxt ctxt_x = encrypt_ckks_at_slot(expr.x, rot);
        helib::Ctxt ctxt_y(*public_key);
        const bool has_y = (expr.y_op != BivariateOp::None);
        if (has_y) {
            ctxt_y = encrypt_ckks_at_slot(expr.y, rot);
        }

        if (rotate_before) {
            helib::rotate(ctxt_x, -rot);
            if (has_y) helib::rotate(ctxt_y, -rot);
        }

        helib::Ctxt ctxt_res(*public_key);
        bool y_applied = !has_y;

        switch (strategy) {
            case EvaluationStrategy::HORNER: {
                ctxt_res = eval_ckks_horner(ctxt_x, expr.coeffs);
                break;
            }
            case EvaluationStrategy::STANDARD: {
                size_t degree = expr.coeffs.size() - 1;
                ctxt_res = encrypt_ckks_broadcast(expr.coeffs.back());
                if (degree > 0) {
                    helib::Ctxt ctxt_x_power = ctxt_x;
                    for (int i = static_cast<int>(degree) - 1; i >= 0; --i) {
                        if (expr.coeffs[i] != 0.0) {
                            helib::Ctxt term = ctxt_x_power;
                            term *= expr.coeffs[i];
                            ctxt_res += term;
                        }
                        if (i > 0) {
                            ctxt_x_power *= ctxt_x;
                        }
                    }
                }
                break;
            }
            case EvaluationStrategy::FACTOR: {
                FactoredRealPoly f = factor_real_polynomial(expr.coeffs);
                if (f.has_algebraic_factors()) {
                    std::vector<helib::Ctxt> factors;
                    factors.reserve(f.linear_roots.size() + 2);
                    bool scale_applied = (std::abs(f.scale - 1.0) <= 1e-12);
                    for (double r : f.linear_roots) {
                        helib::Ctxt fac = ctxt_x;
                        if (r != 0.0) {
                            fac += make_ckks_pt(-r);
                        }
                        if (!scale_applied) {
                            fac *= f.scale;
                            scale_applied = true;
                        }
                        factors.push_back(std::move(fac));
                    }
                    if (!(f.remainder.size() == 1 && std::abs(f.remainder[0] - 1.0) < 1e-12)) {
                        factors.push_back(eval_ckks_horner(ctxt_x, f.remainder));
                    }
                    if (expr.y_op == BivariateOp::MulY) {
                        factors.push_back(ctxt_y);
                        y_applied = true;
                    }
                    while (factors.size() > 1) {
                        std::vector<helib::Ctxt> next;
                        for (size_t i = 0; i + 1 < factors.size(); i += 2) {
                            helib::Ctxt prod = factors[i];
                            prod *= factors[i + 1];
                            next.push_back(std::move(prod));
                        }
                        if (factors.size() % 2 == 1) next.push_back(std::move(factors.back()));
                        factors = std::move(next);
                    }
                    ctxt_res = std::move(factors[0]);
                    if (!scale_applied) {
                        ctxt_res *= f.scale;
                    }
                } else {
                    helib::Ctxt ctxt_x2 = ctxt_x;
                    ctxt_x2.square();
                    ctxt_res = eval_ckks_horner(ctxt_x2, f.even_in_x2);
                    if (expr.y_op == BivariateOp::AddY) {
                        ctxt_res += ctxt_y;
                        y_applied = true;
                    }
                    if (!f.odd_in_x2.empty()) {
                        helib::Ctxt ct_odd = eval_ckks_horner(ctxt_x2, f.odd_in_x2);
                        ct_odd *= ctxt_x;
                        ctxt_res += ct_odd;
                    }
                }
                break;
            }
            default:
                return "ERROR_HELIB_CKKS_UNSUPPORTED_STRATEGY";
        }

        if (!y_applied) {
            if (expr.y_op == BivariateOp::AddY) {
                ctxt_res += ctxt_y;
            } else if (expr.y_op == BivariateOp::MulY) {
                ctxt_res *= ctxt_y;
            }
        }

        if (rotate_after) {
            helib::rotate(ctxt_res, -rot);
        }

        long capacity = ctxt_res.capacity();
        FeedbackContext::getInstance().updateNoiseBudget(static_cast<double>(std::max<long>(0, capacity)));

        helib::PtxtArray ptxt_res(*context);
        ptxt_res.decrypt(ctxt_res, *secret_key);
        std::vector<double> v_res;
        ptxt_res.store(v_res);

        if (v_res.empty() || !std::isfinite(v_res[0])) {
            FeedbackContext::getInstance().updateNoiseBudget(0.0);
            return "ERROR_HELIB_CKKS_DECRYPTION_INVALID";
        }
        return std::to_string(v_res[0]);

    } catch (const helib::RuntimeError& e) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_HELIB_CKKS_RUNTIME_EXCEPTION: " + std::string(e.what());
    } catch (const std::exception& e) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_HELIB_CKKS_EXCEPTION: " + std::string(e.what());
    }
}

std::string HelibAdapter::evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) {
    (void)expr;
    (void)strategy;
    return "HELIB_STUB_LOGIC";
}

std::optional<int64_t> HelibAdapter::get_plaintext_modulus() const {
    if (this->mode == "BGV") {
        return 4999;
    }
    return std::nullopt;
}
