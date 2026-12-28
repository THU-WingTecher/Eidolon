#pragma once

#include "expression.h"
#include "fhe_executor.h"
#include "openfhe.h"
#include <memory>
#include <string>

class OpenfheAdapter : public FheImplementation {
public:
    explicit OpenfheAdapter(const std::string& mode);
    ~OpenfheAdapter() override;

    void setup() override;

    std::string evaluate_polynomial(int64_t input_x, const std::vector<int64_t>& coeffs,
                                    EvaluationStrategy strategy) override;

    std::string evaluate_polynomial(double input_x, const std::vector<double>& coeffs,
                                    EvaluationStrategy strategy) override;

    std::string evaluate_int_expression(const IntExpression& expr,
                                        EvaluationStrategy strategy) override;

    std::string evaluate_real_expression(const RealExpression& expr,
                                         EvaluationStrategy strategy) override;

    std::string evaluate_logical_expression(const std::string& expr,
                                            EvaluationStrategy strategy) override;

    std::optional<int64_t> get_plaintext_modulus() const override;

private:
    double estimate_int_noise_budget_bits(const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct) const;
    lbcrypto::Plaintext make_int_broadcast_pt(int64_t val, size_t slots) const;
    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> eval_int_horner(
        const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct_x,
        const std::vector<int64_t>& coeffs, size_t slots) const;
    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> eval_real_horner(
        const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct_x,
        const std::vector<double>& coeffs, size_t slots) const;

    void ensure_binfhe_large_ctx();
    void ensure_binfhe_floor_ctx();
    void ensure_binfhe_func_ctx();
    std::string eval_bool_tree_fhe(const std::string& tree, EvaluationStrategy strategy, int& out_bit);

    std::string mode;
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> crypto_context;
    lbcrypto::KeyPair<lbcrypto::DCRTPoly> key_pair;

    lbcrypto::BinFHEContext bin_fhe_context;
    lbcrypto::LWEPrivateKey bin_fhe_sk;

    bool has_binfhe_large = false;
    lbcrypto::BinFHEContext bin_fhe_large_ctx;
    lbcrypto::LWEPrivateKey bin_fhe_large_sk;

    bool has_binfhe_floor = false;
    lbcrypto::BinFHEContext bin_fhe_floor_ctx;
    lbcrypto::LWEPrivateKey bin_fhe_floor_sk;

    bool has_binfhe_func = false;
    lbcrypto::BinFHEContext bin_fhe_func_ctx;
    lbcrypto::LWEPrivateKey bin_fhe_func_sk;

    bool is_setup_done = false;
};
