#include "seal_adapter.h"
#include "equivalence.h"
#include "feedback.h"

#include <algorithm>
#include <cmath>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

using namespace seal;

namespace {

inline std::string uint64_to_hex_string(std::uint64_t value) {
    return seal::util::uint_to_hex_string(&value, std::size_t(1));
}

uint64_t pos_mod_u64(int64_t v, uint64_t p) {
    if (p == 0) return 0;
    __int128 m = static_cast<__int128>(v) % static_cast<__int128>(p);
    if (m < 0) m += static_cast<__int128>(p);
    return static_cast<uint64_t>(m);
}

}

SealAdapter::SealAdapter(const std::string& mode)
    : mode(mode), is_setup_done(false), plain_modulus_val(0) {}

SealAdapter::~SealAdapter() = default;

Plaintext SealAdapter::make_int_plaintext(int64_t value, bool batched) const {
    uint64_t u = pos_mod_u64(value, plain_modulus_val);
    if (batched && batch_encoder) {
        Plaintext pt;
        batch_encoder->encode(std::vector<uint64_t>(batch_encoder->slot_count(), u), pt);
        return pt;
    }
    return Plaintext(uint64_to_hex_string(u));
}

Ciphertext SealAdapter::encrypt_int_scalar(int64_t value, bool batched, int32_t target_slot) const {
    Ciphertext ct;
    if (batched && batch_encoder && target_slot > 0) {
        std::vector<uint64_t> slots(batch_encoder->slot_count(), 0);
        slots[static_cast<size_t>(target_slot)] = pos_mod_u64(value, plain_modulus_val);
        Plaintext pt;
        batch_encoder->encode(slots, pt);
        encryptor->encrypt(pt, ct);
        return ct;
    }
    encryptor->encrypt(make_int_plaintext(value, batched), ct);
    return ct;
}

Ciphertext SealAdapter::eval_int_horner(const Ciphertext& ct_x,
                                        const std::vector<int64_t>& coeffs, bool batched) const {
    auto trimmed = trim_leading_zeros(coeffs);
    Ciphertext ct_res = encrypt_int_scalar(trimmed[0], batched);
    for (size_t i = 1; i < trimmed.size(); ++i) {
        evaluator->multiply_inplace(ct_res, ct_x);
        evaluator->relinearize_inplace(ct_res, relin_keys);
        uint64_t ci_mod = pos_mod_u64(trimmed[i], plain_modulus_val);
        if (ci_mod != 0) {
            evaluator->add_plain_inplace(ct_res, make_int_plaintext(trimmed[i], batched));
        }
    }
    return ct_res;
}

Ciphertext SealAdapter::eval_int_factor(const Ciphertext& ct_x,
                                        const std::vector<int64_t>& coeffs,
                                        bool batched,
                                        const Ciphertext* ct_y,
                                        BivariateOp y_op,
                                        bool& y_applied) const {
    FactoredIntPoly f = factor_int_polynomial(coeffs);
    if (f.has_algebraic_factors()) {
        std::vector<Ciphertext> factors;
        factors.reserve(f.linear_roots.size() + 2);
        for (int64_t r : f.linear_roots) {
            Ciphertext fac = ct_x;
            uint64_t neg_r = pos_mod_u64(-r, plain_modulus_val);
            if (neg_r != 0) {
                evaluator->add_plain_inplace(fac, make_int_plaintext(-r, batched));
            }
            factors.push_back(std::move(fac));
        }
        if (!(f.remainder.size() == 1 && f.remainder[0] == 1)) {
            factors.push_back(eval_int_horner(ct_x, f.remainder, batched));
        }
        if (y_op == BivariateOp::MulY && ct_y) {
            factors.push_back(*ct_y);
            y_applied = true;
        }
        while (factors.size() > 1) {
            std::vector<Ciphertext> next;
            for (size_t i = 0; i + 1 < factors.size(); i += 2) {
                Ciphertext prod;
                evaluator->multiply(factors[i], factors[i + 1], prod);
                evaluator->relinearize_inplace(prod, relin_keys);
                next.push_back(std::move(prod));
            }
            if (factors.size() % 2 == 1) next.push_back(std::move(factors.back()));
            factors = std::move(next);
        }
        Ciphertext res = std::move(factors[0]);
        uint64_t sc = pos_mod_u64(f.scale, plain_modulus_val);
        if (sc == 0) {
            return encrypt_int_scalar(0, batched);
        }
        if (sc != 1) {
            evaluator->multiply_plain_inplace(res, make_int_plaintext(f.scale, batched));
        }
        return res;
    }

    Ciphertext ct_x2;
    evaluator->square(ct_x, ct_x2);
    evaluator->relinearize_inplace(ct_x2, relin_keys);

    Ciphertext ct_res = eval_int_horner(ct_x2, f.even_in_x2, batched);
    if (y_op == BivariateOp::AddY && ct_y) {
        evaluator->add_inplace(ct_res, *ct_y);
        y_applied = true;
    }
    if (!f.odd_in_x2.empty()) {
        Ciphertext ct_odd = eval_int_horner(ct_x2, f.odd_in_x2, batched);
        evaluator->multiply_inplace(ct_odd, ct_x);
        evaluator->relinearize_inplace(ct_odd, relin_keys);
        evaluator->add_inplace(ct_res, ct_odd);
    }
    return ct_res;
}

Ciphertext SealAdapter::ckks_multiply_rescale(const Ciphertext& a, const Ciphertext& b) const {
    Ciphertext ca = a;
    Ciphertext cb = b;
    auto idx_a = context->get_context_data(ca.parms_id())->chain_index();
    auto idx_b = context->get_context_data(cb.parms_id())->chain_index();
    if (idx_a > idx_b) {
        evaluator->mod_switch_to_inplace(ca, cb.parms_id());
    } else if (idx_b > idx_a) {
        evaluator->mod_switch_to_inplace(cb, ca.parms_id());
    }
    Ciphertext out;
    evaluator->multiply(ca, cb, out);
    evaluator->relinearize_inplace(out, relin_keys);
    evaluator->rescale_to_next_inplace(out);
    out.scale() = scale;
    return out;
}

Ciphertext SealAdapter::ckks_add_aligned(const Ciphertext& a, const Ciphertext& b) const {
    Ciphertext ca = a;
    Ciphertext cb = b;
    auto idx_a = context->get_context_data(ca.parms_id())->chain_index();
    auto idx_b = context->get_context_data(cb.parms_id())->chain_index();
    if (idx_a > idx_b) {
        evaluator->mod_switch_to_inplace(ca, cb.parms_id());
    } else if (idx_b > idx_a) {
        evaluator->mod_switch_to_inplace(cb, ca.parms_id());
    }
    ca.scale() = scale;
    cb.scale() = scale;
    Ciphertext out;
    evaluator->add(ca, cb, out);
    return out;
}

Ciphertext SealAdapter::ckks_add_plain_aligned(const Ciphertext& ct, double val) const {
    if (val == 0.0) return ct;
    Ciphertext out = ct;
    Plaintext pt;
    ckks_encoder->encode(val, out.scale(), pt);
    evaluator->mod_switch_to_inplace(pt, out.parms_id());
    evaluator->add_plain_inplace(out, pt);
    return out;
}

Ciphertext SealAdapter::ckks_mul_plain_rescale(const Ciphertext& ct, double val) const {
    Ciphertext out;
    Plaintext pt;
    ckks_encoder->encode(val, scale, pt);
    evaluator->mod_switch_to_inplace(pt, ct.parms_id());
    evaluator->multiply_plain(ct, pt, out);
    evaluator->rescale_to_next_inplace(out);
    out.scale() = scale;
    return out;
}

Ciphertext SealAdapter::eval_ckks_horner(const Ciphertext& ct_x,
                                         const std::vector<double>& coeffs) const {
    auto trimmed = trim_leading_zeros(coeffs);
    if (trimmed.size() == 1) {
        Plaintext pt_c0;
        ckks_encoder->encode(trimmed[0], scale, pt_c0);
        Ciphertext res;
        encryptor->encrypt(pt_c0, res);
        return res;
    }
    if (trimmed.size() == 3 && std::abs(trimmed[0] - 1.0) < 1e-12 && std::abs(trimmed[1]) < 1e-12) {
        Ciphertext res = ckks_multiply_rescale(ct_x, ct_x);
        return ckks_add_plain_aligned(res, trimmed[2]);
    }
    Ciphertext res = ct_x;
    if (std::abs(trimmed[0] - 1.0) > 1e-12) {
        res = ckks_mul_plain_rescale(res, trimmed[0]);
    }
    res = ckks_add_plain_aligned(res, trimmed[1]);
    for (size_t i = 2; i < trimmed.size(); ++i) {
        res = ckks_multiply_rescale(res, ct_x);
        res = ckks_add_plain_aligned(res, trimmed[i]);
    }
    return res;
}

void SealAdapter::setup() {
    std::cout << "  -> [SealAdapter] Performing one-time setup for mode: " << this->mode << std::endl;
    try {
        EncryptionParameters parms;
        size_t poly_modulus_degree = 8192;

        if (this->mode == "BFV") {
            parms = EncryptionParameters(scheme_type::bfv);
            parms.set_poly_modulus_degree(poly_modulus_degree);
            parms.set_coeff_modulus(CoeffModulus::BFVDefault(poly_modulus_degree, sec_level_type::tc128));
            parms.set_plain_modulus(1024);
            plain_modulus_val = parms.plain_modulus().value();
        } else if (this->mode == "BGV") {
            parms = EncryptionParameters(scheme_type::bgv);
            parms.set_poly_modulus_degree(poly_modulus_degree);
            parms.set_coeff_modulus(CoeffModulus::BFVDefault(poly_modulus_degree, sec_level_type::tc128));
            parms.set_plain_modulus(65537);
            plain_modulus_val = parms.plain_modulus().value();
        } else if (this->mode == "CKKS") {
            parms = EncryptionParameters(scheme_type::ckks);
            parms.set_poly_modulus_degree(poly_modulus_degree);
            parms.set_coeff_modulus(CoeffModulus::Create(poly_modulus_degree, {50, 35, 35, 35, 50}));
            scale = std::pow(2.0, 35);
        } else {
            throw std::runtime_error("SEAL adapter does not support mode: " + this->mode);
        }

        context = std::make_shared<SEALContext>(parms);
        if (!context->parameters_set()) {
            throw std::runtime_error(std::string("SEAL parameters are not valid: ") + context->parameter_error_message());
        }
        KeyGenerator keygen(*context);
        secret_key = keygen.secret_key();
        keygen.create_public_key(public_key);
        keygen.create_relin_keys(relin_keys);
        encryptor = std::make_unique<Encryptor>(*context, public_key);
        evaluator = std::make_unique<Evaluator>(*context);
        decryptor = std::make_unique<Decryptor>(*context, secret_key);
        if (this->mode == "BGV") {
            batch_encoder = std::make_unique<BatchEncoder>(*context);
            keygen.create_galois_keys(std::vector<int>{1, 2, 3}, galois_keys);
        } else if (this->mode == "CKKS") {
            ckks_encoder = std::make_unique<CKKSEncoder>(*context);
            keygen.create_galois_keys(std::vector<int>{1, 2, 3}, galois_keys);
        }
        is_setup_done = true;

        if (this->mode == "BFV" || this->mode == "BGV") {
            Plaintext fresh_pt("1");
            Ciphertext fresh_ct;
            encryptor->encrypt(fresh_pt, fresh_ct);
            int init_budget = decryptor->invariant_noise_budget(fresh_ct);
            FeedbackContext::getInstance().setInitialNoiseBudget(static_cast<double>(init_budget));
        } else if (this->mode == "CKKS") {
            auto first_data = context->first_context_data();
            double init_bits = static_cast<double>(first_data->total_coeff_modulus_bit_count());
            FeedbackContext::getInstance().setInitialNoiseBudget(init_bits);
        }
        std::cout << "  -> [SealAdapter] Setup complete for mode: " << this->mode << std::endl;
    } catch (const std::exception& e) {
        throw std::runtime_error("SEAL setup failed for mode " + this->mode + ": " + std::string(e.what()));
    }
}

Ciphertext SealAdapter::bfv_evaluate_power(int64_t input_x, const std::vector<int64_t>& coeffs) const {
    Ciphertext x_encrypted = encrypt_int_scalar(input_x, false);
    size_t degree = coeffs.size() - 1;
    Ciphertext result_encrypted = encrypt_int_scalar(coeffs.back(), false);

    for (int i = static_cast<int>(degree) - 1; i >= 0; --i) {
        uint64_t ci = pos_mod_u64(coeffs[i], plain_modulus_val);
        if (ci == 0) continue;

        Ciphertext x_power;
        evaluator->exponentiate(x_encrypted, static_cast<uint64_t>(degree - i), relin_keys, x_power);

        Ciphertext term;
        evaluator->multiply_plain(x_power, Plaintext(uint64_to_hex_string(ci)), term);
        evaluator->add_inplace(result_encrypted, term);
    }
    return result_encrypted;
}

Ciphertext SealAdapter::bgv_evaluate_power(int64_t input_x, const std::vector<int64_t>& coeffs) const {
    return bfv_evaluate_power(input_x, coeffs);
}

std::string SealAdapter::evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs,
                                             EvaluationStrategy strategy) {
    IntExpression expr;
    expr.x = input_x;
    expr.coeffs = coeffs;
    return evaluate_int_expression(expr, strategy);
}

std::string SealAdapter::evaluate_int_expression(const IntExpression& expr,
                                                 EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (expr.coeffs.empty()) return "0";
    if (this->mode != "BGV" && this->mode != "BFV") return "ERROR_INVALID_MODE_FOR_INT";

    try {
        const int32_t rot = (this->mode == "BGV") ? eidolon_expr::clamp_rot_steps(expr.rot_steps) : 0;
        const bool batched = (this->mode == "BGV" && rot > 0);
        const bool rotate_before = (batched && strategy == EvaluationStrategy::HORNER);
        const bool rotate_after = (batched && strategy != EvaluationStrategy::HORNER);

        Ciphertext ct_x = encrypt_int_scalar(expr.x, batched, rot);
        Ciphertext ct_y;
        const Ciphertext* ct_y_ptr = nullptr;
        if (expr.y_op != BivariateOp::None) {
            ct_y = encrypt_int_scalar(expr.y, batched, rot);
            ct_y_ptr = &ct_y;
        }

        if (rotate_before) {
            evaluator->rotate_rows_inplace(ct_x, rot, galois_keys);
            if (ct_y_ptr) evaluator->rotate_rows_inplace(ct_y, rot, galois_keys);
        }

        Ciphertext ct_res;
        bool y_applied = (expr.y_op == BivariateOp::None);

        switch (strategy) {
            case EvaluationStrategy::HORNER:
                ct_res = eval_int_horner(ct_x, expr.coeffs, batched);
                break;
            case EvaluationStrategy::STANDARD: {
                size_t degree = expr.coeffs.size() - 1;
                ct_res = encrypt_int_scalar(expr.coeffs.back(), batched);
                Ciphertext ct_x_power = ct_x;
                for (int i = static_cast<int>(degree) - 1; i >= 0; --i) {
                    uint64_t ci = pos_mod_u64(expr.coeffs[i], plain_modulus_val);
                    if (ci != 0) {
                        Ciphertext term;
                        evaluator->multiply_plain(ct_x_power, make_int_plaintext(expr.coeffs[i], batched), term);
                        evaluator->add_inplace(ct_res, term);
                    }
                    if (i > 0) {
                        evaluator->multiply_inplace(ct_x_power, ct_x);
                        evaluator->relinearize_inplace(ct_x_power, relin_keys);
                    }
                }
                break;
            }
            case EvaluationStrategy::POWER:
                ct_res = (this->mode == "BGV") ? bgv_evaluate_power(expr.x, expr.coeffs)
                                               : bfv_evaluate_power(expr.x, expr.coeffs);
                break;
            case EvaluationStrategy::FACTOR:
                ct_res = eval_int_factor(ct_x, expr.coeffs, batched, ct_y_ptr, expr.y_op, y_applied);
                break;
            default:
                return "ERROR_SEAL_UNSUPPORTED_STRATEGY";
        }

        if (!y_applied && ct_y_ptr) {
            if (expr.y_op == BivariateOp::AddY) {
                evaluator->add_inplace(ct_res, *ct_y_ptr);
            } else if (expr.y_op == BivariateOp::MulY) {
                evaluator->multiply_inplace(ct_res, *ct_y_ptr);
                evaluator->relinearize_inplace(ct_res, relin_keys);
            }
        }

        if (rotate_after) {
            evaluator->rotate_rows_inplace(ct_res, rot, galois_keys);
        }

        try {
            int noise_budget = decryptor->invariant_noise_budget(ct_res);
            FeedbackContext::getInstance().updateNoiseBudget(static_cast<double>(noise_budget));
        } catch (const std::logic_error&) {
            FeedbackContext::getInstance().updateNoiseBudget(0.0);
        }

        Plaintext ptxt_res;
        decryptor->decrypt(ct_res, ptxt_res);

        if (this->mode == "BGV") {
            int64_t final_result = 0;
            if (batched) {
                std::vector<uint64_t> decoded;
                batch_encoder->decode(ptxt_res, decoded);
                final_result = static_cast<int64_t>(decoded[0]);
            } else {
                final_result = static_cast<int64_t>(std::stoull(ptxt_res.to_string(), nullptr, 16));
            }
            const int64_t p_half = static_cast<int64_t>(plain_modulus_val / 2);
            if (final_result > p_half) final_result -= static_cast<int64_t>(plain_modulus_val);
            return std::to_string(final_result);
        }
        std::string hex_val = ptxt_res.to_string();
        return (hex_val == "0") ? "0" : ("0x" + hex_val);

    } catch (const std::exception& e) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_SEAL_" + this->mode + "_EXCEPTION: " + std::string(e.what());
    }
}

std::string SealAdapter::evaluate_polynomial(double input_x, const std::vector<double>& coeffs,
                                             EvaluationStrategy strategy) {
    RealExpression expr;
    expr.x = input_x;
    expr.coeffs = coeffs;
    return evaluate_real_expression(expr, strategy);
}

std::string SealAdapter::evaluate_real_expression(const RealExpression& expr,
                                                  EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (this->mode != "CKKS") return "ERROR_INVALID_MODE_FOR_DOUBLE";

    if (expr.coeffs.empty()) {
        auto first_data = context->first_context_data();
        if (first_data) {
            FeedbackContext::getInstance().updateNoiseBudget(
                static_cast<double>(first_data->total_coeff_modulus_bit_count()));
        }
        return "0.0";
    }
    if (!std::isfinite(expr.x) || !std::isfinite(expr.y) ||
        std::abs(expr.x) > 1e100 || std::abs(expr.y) > 1e100 ||
        std::any_of(expr.coeffs.begin(), expr.coeffs.end(),
                    [](double c) { return !std::isfinite(c) || std::abs(c) > 1e100; })) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_SEAL_CKKS_NON_FINITE";
    }
    if (std::all_of(expr.coeffs.begin(), expr.coeffs.end(), [](double c) { return c == 0.0; }) &&
        expr.y_op == BivariateOp::None) {
        auto first_data = context->first_context_data();
        if (first_data) {
            FeedbackContext::getInstance().updateNoiseBudget(
                static_cast<double>(first_data->total_coeff_modulus_bit_count()));
        }
        return "0.0";
    }

    try {
        const int32_t rot = eidolon_expr::clamp_rot_steps(expr.rot_steps);
        const bool rotate_before = (rot > 0 && strategy == EvaluationStrategy::HORNER);
        const bool rotate_after = (rot > 0 && strategy != EvaluationStrategy::HORNER);

        Plaintext ptxt_x;
        if (rot > 0) {
            std::vector<double> vx(ckks_encoder->slot_count(), 0.0);
            vx[static_cast<size_t>(rot)] = expr.x;
            ckks_encoder->encode(vx, scale, ptxt_x);
        } else {
            ckks_encoder->encode(expr.x, scale, ptxt_x);
        }
        Ciphertext ct_x;
        encryptor->encrypt(ptxt_x, ct_x);

        Ciphertext ct_y;
        bool has_y = (expr.y_op != BivariateOp::None);
        if (has_y) {
            Plaintext ptxt_y;
            if (rot > 0) {
                std::vector<double> vy(ckks_encoder->slot_count(), 0.0);
                vy[static_cast<size_t>(rot)] = expr.y;
                ckks_encoder->encode(vy, scale, ptxt_y);
            } else {
                ckks_encoder->encode(expr.y, scale, ptxt_y);
            }
            encryptor->encrypt(ptxt_y, ct_y);
        }

        if (rotate_before) {
            evaluator->rotate_vector_inplace(ct_x, rot, galois_keys);
            if (has_y) evaluator->rotate_vector_inplace(ct_y, rot, galois_keys);
        }

        Ciphertext encrypted_result;
        bool y_applied = !has_y;

        if (strategy == EvaluationStrategy::HORNER) {
            encrypted_result = eval_ckks_horner(ct_x, expr.coeffs);
        } else if (strategy == EvaluationStrategy::FACTOR) {
            FactoredRealPoly f = factor_real_polynomial(expr.coeffs);
            if (f.has_algebraic_factors()) {
                std::vector<Ciphertext> factors;
                factors.reserve(f.linear_roots.size() + 2);
                bool scale_applied = (std::abs(f.scale - 1.0) <= 1e-12);
                for (double r : f.linear_roots) {
                    Ciphertext fac = ckks_add_plain_aligned(ct_x, -r);
                    if (!scale_applied) {
                        fac = ckks_mul_plain_rescale(fac, f.scale);
                        scale_applied = true;
                    }
                    factors.push_back(std::move(fac));
                }
                if (!(f.remainder.size() == 1 && std::abs(f.remainder[0] - 1.0) < 1e-12)) {
                    factors.push_back(eval_ckks_horner(ct_x, f.remainder));
                }
                if (expr.y_op == BivariateOp::MulY) {
                    factors.push_back(ct_y);
                    y_applied = true;
                }
                while (factors.size() > 1) {
                    std::vector<Ciphertext> next;
                    for (size_t i = 0; i + 1 < factors.size(); i += 2) {
                        next.push_back(ckks_multiply_rescale(factors[i], factors[i + 1]));
                    }
                    if (factors.size() % 2 == 1) next.push_back(std::move(factors.back()));
                    factors = std::move(next);
                }
                encrypted_result = std::move(factors[0]);
                if (!scale_applied) {
                    encrypted_result = ckks_mul_plain_rescale(encrypted_result, f.scale);
                }
            } else {
                Ciphertext ct_x2;
                evaluator->square(ct_x, ct_x2);
                evaluator->relinearize_inplace(ct_x2, relin_keys);
                evaluator->rescale_to_next_inplace(ct_x2);
                ct_x2.scale() = scale;

                encrypted_result = eval_ckks_horner(ct_x2, f.even_in_x2);
                if (expr.y_op == BivariateOp::AddY) {
                    encrypted_result = ckks_add_aligned(encrypted_result, ct_y);
                    y_applied = true;
                }
                if (!f.odd_in_x2.empty()) {
                    Ciphertext ct_odd = eval_ckks_horner(ct_x2, f.odd_in_x2);
                    ct_odd = ckks_multiply_rescale(ct_odd, ct_x);
                    encrypted_result = ckks_add_aligned(encrypted_result, ct_odd);
                }
            }
        } else {
            size_t degree = expr.coeffs.size() - 1;
            std::map<size_t, Ciphertext> terms;
            Ciphertext x_power = ct_x;
            for (size_t k = 1; k <= degree; ++k) {
                size_t coeff_idx = degree - k;
                if (expr.coeffs[coeff_idx] != 0.0) {
                    if (std::abs(expr.coeffs[coeff_idx] - 1.0) <= 1e-12) {
                        terms[k] = x_power;
                    } else {
                        terms[k] = ckks_mul_plain_rescale(x_power, expr.coeffs[coeff_idx]);
                    }
                }
                if (k < degree) {
                    x_power = ckks_multiply_rescale(x_power, ct_x);
                }
            }

            Plaintext const_pt;
            ckks_encoder->encode(expr.coeffs.back(), scale, const_pt);
            Ciphertext const_ct;
            encryptor->encrypt(const_pt, const_ct);
            terms[0] = std::move(const_ct);

            auto it = terms.begin();
            encrypted_result = it->second;
            for (++it; it != terms.end(); ++it) {
                encrypted_result = ckks_add_aligned(encrypted_result, it->second);
            }
        }

        if (!y_applied) {
            if (expr.y_op == BivariateOp::AddY) {
                encrypted_result = ckks_add_aligned(encrypted_result, ct_y);
            } else if (expr.y_op == BivariateOp::MulY) {
                encrypted_result = ckks_multiply_rescale(encrypted_result, ct_y);
            }
        }

        if (rotate_after) {
            evaluator->rotate_vector_inplace(encrypted_result, rot, galois_keys);
        }

        auto ctx_data = context->get_context_data(encrypted_result.parms_id());
        if (ctx_data) {
            double rem_bits = static_cast<double>(ctx_data->total_coeff_modulus_bit_count());
            double native_est = expr.coeffs[0];
            for (size_t i = 1; i < expr.coeffs.size(); ++i) native_est = native_est * expr.x + expr.coeffs[i];
            if (expr.y_op == BivariateOp::AddY) native_est += expr.y;
            else if (expr.y_op == BivariateOp::MulY) native_est *= expr.y;
            const int headroom_bits = ctx_data->total_coeff_modulus_bit_count() - 37;
            const double safe_limit = (headroom_bits > 0) ? std::ldexp(1.0, headroom_bits) : 1.0;
            if (!std::isfinite(native_est) || std::abs(native_est) >= safe_limit) {
                rem_bits = 0.0;
            } else if (ctx_data->chain_index() == 0) {
                rem_bits = 1.0;
            }
            FeedbackContext::getInstance().updateNoiseBudget(rem_bits);
        }

        Plaintext plain_result;
        decryptor->decrypt(encrypted_result, plain_result);
        std::vector<double> result;
        ckks_encoder->decode(plain_result, result);
        if (result.empty() || !std::isfinite(result[0])) {
            FeedbackContext::getInstance().updateNoiseBudget(0.0);
            return "ERROR_SEAL_CKKS_NON_FINITE";
        }
        return std::to_string(result[0]);

    } catch (const std::exception& e) {
        FeedbackContext::getInstance().updateNoiseBudget(0.0);
        return "ERROR_SEAL_CKKS_EXCEPTION: " + std::string(e.what());
    }
}

std::string SealAdapter::evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) {
    (void)expr;
    (void)strategy;
    return "SEAL_LOGIC_NOT_SUPPORTED";
}

std::optional<int64_t> SealAdapter::get_plaintext_modulus() const {
    if (is_setup_done && (this->mode == "BFV" || this->mode == "BGV")) {
        return static_cast<int64_t>(plain_modulus_val);
    }
    return std::nullopt;
}
