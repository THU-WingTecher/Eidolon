#include "tfhe_adapter.h"
#include "equivalence.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

class LweSampleArray {
public:
    LweSampleArray(int count, const LweParams* params)
        : count_(count), ptr_(new_LweSample_array(count, params)) {}
    ~LweSampleArray() {
        if (ptr_) delete_LweSample_array(count_, ptr_);
    }
    LweSampleArray(const LweSampleArray&) = delete;
    LweSampleArray& operator=(const LweSampleArray&) = delete;
    LweSampleArray(LweSampleArray&& other) noexcept : count_(other.count_), ptr_(other.ptr_) {
        other.count_ = 0;
        other.ptr_ = nullptr;
    }
    LweSampleArray& operator=(LweSampleArray&& other) noexcept {
        if (this != &other) {
            if (ptr_) delete_LweSample_array(count_, ptr_);
            count_ = other.count_;
            ptr_ = other.ptr_;
            other.count_ = 0;
            other.ptr_ = nullptr;
        }
        return *this;
    }
    LweSample* get() { return ptr_; }
    const LweSample* get() const { return ptr_; }

private:
    int count_ = 0;
    LweSample* ptr_ = nullptr;
};

void copy_bits(LweSample* dest, const LweSample* src, int num_bits,
               const TFheGateBootstrappingCloudKeySet* ck) {
    for (int i = 0; i < num_bits; ++i) {
        bootsCOPY(dest + i, src + i, ck);
    }
}

uint32_t mod_pow2(int64_t val, int num_bits) {
    const uint32_t mask = (1u << num_bits) - 1u;
    return static_cast<uint32_t>(val) & mask;
}

}

TfheAdapter::TfheAdapter(const std::string& mode)
    : mode(mode), is_setup_done(false) {
    if (mode != "TFHE") {
        throw std::runtime_error("TfheAdapter only supports TFHE mode.");
    }
}

TfheAdapter::~TfheAdapter() {
    if (key) delete_gate_bootstrapping_secret_keyset(key);
    if (params) delete_gate_bootstrapping_parameters(params);
}

void TfheAdapter::setup() {
    std::cout << "  -> [TfheAdapter] Performing one-time setup for mode: " << this->mode << std::endl;
    if (this->mode != "TFHE") return;

    try {
        const int minimum_lambda = 110;
        params = new_default_gate_bootstrapping_parameters(minimum_lambda);
        key = new_random_gate_bootstrapping_secret_keyset(params);
        cloud_key = &key->cloud;
        is_setup_done = true;
        std::cout << "  -> [TfheAdapter] Setup complete for TFHE with " << nb_bits << " bits." << std::endl;
    } catch (const std::exception& e) {
        throw std::runtime_error("TFHE setup failed: " + std::string(e.what()));
    }
}

void TfheAdapter::encrypt_int_to_bits(LweSample* cipher_array, uint32_t plaintext_val,
                                      int num_bits, const TFheGateBootstrappingSecretKeySet* sk) const {
    for (int i = 0; i < num_bits; ++i) {
        bootsSymEncrypt(cipher_array + i, static_cast<int>((plaintext_val >> i) & 1u), sk);
    }
}

uint32_t TfheAdapter::decrypt_bits_to_uint(const LweSample* cipher_array,
                                           int num_bits, const TFheGateBootstrappingSecretKeySet* sk) const {
    uint32_t val = 0;
    for (int i = 0; i < num_bits; ++i) {
        if (bootsSymDecrypt(cipher_array + i, sk)) {
            val |= (1u << i);
        }
    }
    return val;
}

void TfheAdapter::add_mod_bits(LweSample* sum, const LweSample* a, const LweSample* b, int num_bits) const {
    const LweParams* lp = params->in_out_params;
    LweSampleArray carry_in(1, lp);
    LweSampleArray carry_out(1, lp);
    LweSampleArray temp_xor(1, lp);
    LweSampleArray temp_and1(1, lp);
    LweSampleArray temp_and2(1, lp);
    LweSampleArray out_buf(num_bits, lp);

    bootsCONSTANT(carry_in.get(), 0, cloud_key);
    for (int i = 0; i < num_bits; ++i) {
        bootsXOR(temp_xor.get(), a + i, b + i, cloud_key);
        bootsXOR(out_buf.get() + i, temp_xor.get(), carry_in.get(), cloud_key);
        if (i + 1 < num_bits) {
            bootsAND(temp_and1.get(), a + i, b + i, cloud_key);
            bootsAND(temp_and2.get(), carry_in.get(), temp_xor.get(), cloud_key);
            bootsOR(carry_out.get(), temp_and1.get(), temp_and2.get(), cloud_key);
            bootsCOPY(carry_in.get(), carry_out.get(), cloud_key);
        }
    }
    copy_bits(sum, out_buf.get(), num_bits, cloud_key);
}

void TfheAdapter::mul_mod_bits(LweSample* prod, const LweSample* a, const LweSample* b, int num_bits) const {
    const LweParams* lp = params->in_out_params;
    LweSampleArray acc(num_bits, lp);
    LweSampleArray shifted(num_bits, lp);
    LweSampleArray next_acc(num_bits, lp);

    for (int i = 0; i < num_bits; ++i) {
        LweSample* target = (i == 0) ? acc.get() : shifted.get();
        for (int k = 0; k < num_bits; ++k) {
            if (k < i) {
                bootsCONSTANT(target + k, 0, cloud_key);
            } else {
                bootsAND(target + k, a + (k - i), b + i, cloud_key);
            }
        }
        if (i > 0) {
            add_mod_bits(next_acc.get(), acc.get(), shifted.get(), num_bits);
            copy_bits(acc.get(), next_acc.get(), num_bits, cloud_key);
        }
    }
    copy_bits(prod, acc.get(), num_bits, cloud_key);
}

void TfheAdapter::eval_horner_bits(LweSample* out, const LweSample* cipher_x,
                                   const std::vector<int64_t>& coeffs, int num_bits) const {
    const LweParams* lp = params->in_out_params;
    auto trimmed = trim_leading_zeros(coeffs);
    encrypt_int_to_bits(out, mod_pow2(trimmed[0], num_bits), num_bits, key);

    LweSampleArray tmp(num_bits, lp);
    LweSampleArray c_ct(num_bits, lp);
    for (size_t i = 1; i < trimmed.size(); ++i) {
        mul_mod_bits(tmp.get(), out, cipher_x, num_bits);
        uint32_t ci = mod_pow2(trimmed[i], num_bits);
        if (ci != 0) {
            encrypt_int_to_bits(c_ct.get(), ci, num_bits, key);
            add_mod_bits(out, tmp.get(), c_ct.get(), num_bits);
        } else {
            copy_bits(out, tmp.get(), num_bits, cloud_key);
        }
    }
}

std::string TfheAdapter::evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs,
                                             EvaluationStrategy strategy) {
    IntExpression expr;
    expr.x = input_x;
    expr.coeffs = coeffs;
    return evaluate_int_expression(expr, strategy);
}

std::string TfheAdapter::evaluate_int_expression(const IntExpression& expr,
                                                 EvaluationStrategy strategy) {
    if (!is_setup_done) return "ERROR_NOT_INITIALIZED";
    if (this->mode != "TFHE") return "ERROR_INVALID_MODE_FOR_INT";
    if (expr.coeffs.empty()) return "0";

    const LweParams* lp = params->in_out_params;

    try {
        LweSampleArray cipher_x(nb_bits, lp);
        LweSampleArray final_result(nb_bits, lp);
        encrypt_int_to_bits(cipher_x.get(), mod_pow2(expr.x, nb_bits), nb_bits, key);

        if (strategy == EvaluationStrategy::HORNER) {
            eval_horner_bits(final_result.get(), cipher_x.get(), expr.coeffs, nb_bits);
        } else if (strategy == EvaluationStrategy::STANDARD) {
            size_t degree = expr.coeffs.size() - 1;
            encrypt_int_to_bits(final_result.get(), mod_pow2(expr.coeffs.back(), nb_bits), nb_bits, key);
            if (degree > 0) {
                LweSampleArray x_power(nb_bits, lp);
                LweSampleArray c_ct(nb_bits, lp);
                LweSampleArray term(nb_bits, lp);
                LweSampleArray next_power(nb_bits, lp);
                copy_bits(x_power.get(), cipher_x.get(), nb_bits, cloud_key);

                for (int i = static_cast<int>(degree) - 1; i >= 0; --i) {
                    uint32_t ci = mod_pow2(expr.coeffs[i], nb_bits);
                    if (ci == 1) {
                        add_mod_bits(final_result.get(), final_result.get(), x_power.get(), nb_bits);
                    } else if (ci != 0) {
                        encrypt_int_to_bits(c_ct.get(), ci, nb_bits, key);
                        mul_mod_bits(term.get(), c_ct.get(), x_power.get(), nb_bits);
                        add_mod_bits(final_result.get(), final_result.get(), term.get(), nb_bits);
                    }
                    if (i > 0) {
                        mul_mod_bits(next_power.get(), x_power.get(), cipher_x.get(), nb_bits);
                        copy_bits(x_power.get(), next_power.get(), nb_bits, cloud_key);
                    }
                }
            }
        } else if (strategy == EvaluationStrategy::FACTOR) {
            FactoredIntPoly f = factor_int_polynomial(expr.coeffs);
            if (f.has_algebraic_factors()) {
                std::vector<LweSampleArray> factors;
                factors.reserve(f.linear_roots.size() + 1);
                LweSampleArray nr_ct(nb_bits, lp);
                for (int64_t r : f.linear_roots) {
                    LweSampleArray fac(nb_bits, lp);
                    uint32_t nr = mod_pow2(-r, nb_bits);
                    if (nr != 0) {
                        encrypt_int_to_bits(nr_ct.get(), nr, nb_bits, key);
                        add_mod_bits(fac.get(), cipher_x.get(), nr_ct.get(), nb_bits);
                    } else {
                        copy_bits(fac.get(), cipher_x.get(), nb_bits, cloud_key);
                    }
                    factors.push_back(std::move(fac));
                }
                if (!(f.remainder.size() == 1 && f.remainder[0] == 1)) {
                    LweSampleArray rem(nb_bits, lp);
                    eval_horner_bits(rem.get(), cipher_x.get(), f.remainder, nb_bits);
                    factors.push_back(std::move(rem));
                }
                while (factors.size() > 1) {
                    std::vector<LweSampleArray> next;
                    for (size_t i = 0; i + 1 < factors.size(); i += 2) {
                        LweSampleArray prod(nb_bits, lp);
                        mul_mod_bits(prod.get(), factors[i].get(), factors[i + 1].get(), nb_bits);
                        next.push_back(std::move(prod));
                    }
                    if (factors.size() % 2 == 1) next.push_back(std::move(factors.back()));
                    factors = std::move(next);
                }
                copy_bits(final_result.get(), factors[0].get(), nb_bits, cloud_key);
                uint32_t sc = mod_pow2(f.scale, nb_bits);
                if (sc == 0) {
                    encrypt_int_to_bits(final_result.get(), 0, nb_bits, key);
                } else if (sc != 1) {
                    LweSampleArray sc_ct(nb_bits, lp);
                    encrypt_int_to_bits(sc_ct.get(), sc, nb_bits, key);
                    mul_mod_bits(final_result.get(), final_result.get(), sc_ct.get(), nb_bits);
                }
            } else {
                LweSampleArray x2(nb_bits, lp);
                mul_mod_bits(x2.get(), cipher_x.get(), cipher_x.get(), nb_bits);
                eval_horner_bits(final_result.get(), x2.get(), f.even_in_x2, nb_bits);
                if (!f.odd_in_x2.empty()) {
                    LweSampleArray odd_val(nb_bits, lp);
                    eval_horner_bits(odd_val.get(), x2.get(), f.odd_in_x2, nb_bits);
                    mul_mod_bits(odd_val.get(), odd_val.get(), cipher_x.get(), nb_bits);
                    add_mod_bits(final_result.get(), final_result.get(), odd_val.get(), nb_bits);
                }
            }
        } else {
            return "ERROR_TFHE_UNSUPPORTED_STRATEGY";
        }

        if (expr.y_op != BivariateOp::None) {
            LweSampleArray cipher_y(nb_bits, lp);
            encrypt_int_to_bits(cipher_y.get(), mod_pow2(expr.y, nb_bits), nb_bits, key);
            if (expr.y_op == BivariateOp::AddY) {
                add_mod_bits(final_result.get(), final_result.get(), cipher_y.get(), nb_bits);
            } else if (expr.y_op == BivariateOp::MulY) {
                mul_mod_bits(final_result.get(), final_result.get(), cipher_y.get(), nb_bits);
            }
        }

        int64_t decrypted_val = static_cast<int64_t>(decrypt_bits_to_uint(final_result.get(), nb_bits, key));
        const int64_t modulus = (1LL << nb_bits);
        if (decrypted_val > modulus / 2) {
            decrypted_val -= modulus;
        }
        return std::to_string(decrypted_val);

    } catch (const std::exception& e) {
        return "ERROR_TFHE_EXCEPTION: " + std::string(e.what());
    }
}

std::string TfheAdapter::evaluate_polynomial(double, const std::vector<double>&, EvaluationStrategy) {
    return "TFHE_STUB_DOUBLE_UNSUPPORTED";
}

std::string TfheAdapter::evaluate_logical_expression(const std::string& expr, EvaluationStrategy strategy) {
    (void)expr;
    (void)strategy;
    return "TFHE_STUB_LOGIC_UNSUPPORTED";
}

std::optional<int64_t> TfheAdapter::get_plaintext_modulus() const {
    if (is_setup_done) {
        return static_cast<int64_t>(1 << nb_bits);
    }
    return std::nullopt;
}
