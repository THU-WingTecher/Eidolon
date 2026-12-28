#pragma once

#include "fhe_executor.h"
#include "seal/seal.h"
#include <memory>

class SealAdapter : public FheImplementation {
public:
    explicit SealAdapter(const std::string& mode);
    ~SealAdapter() override;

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
    seal::Plaintext make_int_plaintext(int64_t value, bool batched) const;
    seal::Ciphertext encrypt_int_scalar(int64_t value, bool batched, int32_t target_slot = 0) const;
    seal::Ciphertext eval_int_horner(const seal::Ciphertext& ct_x,
                                     const std::vector<int64_t>& coeffs, bool batched) const;
    seal::Ciphertext eval_int_factor(const seal::Ciphertext& ct_x,
                                     const std::vector<int64_t>& coeffs,
                                     bool batched,
                                     const seal::Ciphertext* ct_y,
                                     BivariateOp y_op,
                                     bool& y_applied) const;

    seal::Ciphertext ckks_multiply_rescale(const seal::Ciphertext& a,
                                           const seal::Ciphertext& b) const;
    seal::Ciphertext ckks_add_aligned(const seal::Ciphertext& a,
                                      const seal::Ciphertext& b) const;
    seal::Ciphertext ckks_add_plain_aligned(const seal::Ciphertext& ct, double val) const;
    seal::Ciphertext ckks_mul_plain_rescale(const seal::Ciphertext& ct, double val) const;
    seal::Ciphertext eval_ckks_horner(const seal::Ciphertext& ct_x,
                                      const std::vector<double>& coeffs) const;

    std::string mode;
    bool is_setup_done = false;

    std::shared_ptr<seal::SEALContext> context;
    seal::SecretKey secret_key;
    seal::PublicKey public_key;
    seal::RelinKeys relin_keys;
    seal::GaloisKeys galois_keys;

    std::unique_ptr<seal::Encryptor> encryptor;
    std::unique_ptr<seal::Evaluator> evaluator;
    std::unique_ptr<seal::Decryptor> decryptor;
    std::unique_ptr<seal::BatchEncoder> batch_encoder;
    std::unique_ptr<seal::CKKSEncoder> ckks_encoder;

    double scale = 0.0;
    uint64_t plain_modulus_val = 0;

    seal::Ciphertext bfv_evaluate_power(int64_t input_x, const std::vector<int64_t>& coeffs) const;
    seal::Ciphertext bgv_evaluate_power(int64_t input_x, const std::vector<int64_t>& coeffs) const;
};
