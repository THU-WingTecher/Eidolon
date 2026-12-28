#include "api_fuzz.h"
#include "feedback.h"
#include "mwe_generator.h"

#include <cmath>
#include <complex>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <vector>

#include "binfhecontext.h"
#include "math/nbtheory.h"
#include "openfhe.h"
#include "seal/seal.h"
#include <helib/binaryArith.h>
#include <helib/helib.h>
#include <helib/intraSlot.h>
#include "tfhe.h"

namespace eidolon_api_fuzz {

bool is_enabled() {
    const char* env = std::getenv("EIDOLON_API_FUZZ");
    return env && std::string(env) == "1";
}

bool supports(const std::string& library, const std::string& mode) {
    return (library == "OpenFHE" && (mode == "CKKS" || mode == "TFHE")) ||
           ((library == "HELib" || library == "HElib") && mode == "BGV") ||
           (library == "SEAL" && mode == "CKKS") ||
           (library == "TFHE" && mode == "TFHE");
}

namespace {

void fuzz_openfhe_ckks_api(const uint8_t* data, size_t size) {
    if (size < 2) return;
    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    const uint8_t selector = data[0] % 2;
    if (selector == 0) {
        static const uint32_t kScaleMods[3] = {50, 55, 59};
        static const uint32_t kRingDims[2] = {64, 128};
        uint32_t scale_mod = kScaleMods[data[1] % 3];
        uint32_t ring_dim = kRingDims[(data[1] >> 2) % 2];
        double operand = (size >= 3 && (data[2] % 2 == 0)) ? 1.0 : static_cast<double>((data[1] % 16) + 1);

        try {
            lbcrypto::CCParams<lbcrypto::CryptoContextCKKSRNS> params;
            params.SetMultiplicativeDepth(1);
            params.SetScalingModSize(scale_mod);
            params.SetBatchSize(8);
            params.SetRingDim(ring_dim);
            params.SetSecurityLevel(lbcrypto::HEStd_NotSet);

            auto cc = lbcrypto::GenCryptoContext(params);
            cc->Enable(lbcrypto::PKE);
            cc->Enable(lbcrypto::KEYSWITCH);
            cc->Enable(lbcrypto::LEVELEDSHE);
            auto kp = cc->KeyGen();

            std::vector<double> vals = {1.0, 2.0, 3.0, 4.0};
            auto pt = cc->MakeCKKSPackedPlaintext(vals);
            auto ct = cc->Encrypt(kp.publicKey, pt);
            auto ct_out = cc->EvalMult(ct, operand);

            lbcrypto::Plaintext dec;
            cc->Decrypt(kp.secretKey, ct_out, &dec);
            dec->SetLength(4);
            double got = dec->GetRealPackedValue()[0];
            double expected = vals[0] * operand;
            if (std::isfinite(got) && std::abs(got - expected) > 0.5) {
                fb.recordRawMismatch();
                fb.recordConfirmedBug();
                std::cerr << "[API-FUZZ] OpenFHE/CKKS silent correctness bug detected: "
                          << "scaleModSize=" << scale_mod << " ringDim=" << ring_dim
                          << " operand=" << operand << " expected=" << expected
                          << " got=" << got << std::endl;
                if (const char* mwe_dir = std::getenv("EIDOLON_MWE_DIR")) {
                    if (mwe_dir[0] != '\0') {
                        eidolon_mwe::generate_openfhe_ckks_boundary_mwe(
                            scale_mod, ring_dim, operand, expected, got, mwe_dir);
                    }
                }
            } else {
                fb.recordValidInput();
            }
        } catch (const std::exception&) {}
    } else {
        int32_t rot_idx = -static_cast<int32_t>((data[1] % 8) + 1);
        uint32_t log_m = 10u + (size >= 3 ? (data[2] % 12u) : 10u);
        uint32_t m = 1u << log_m;
        volatile int32_t vi = rot_idx;
        volatile uint32_t vm = m;
        uint32_t idx = lbcrypto::FindAutomorphismIndex2nComplex(vi, vm);
        (void)idx;
        fb.recordValidInput();
    }
}

void fuzz_openfhe_binfhe_api(const uint8_t* data, size_t size) {
    if (size < 2) return;
    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    static bool inited = false;
    static lbcrypto::BinFHEContext cc;
    static lbcrypto::LWEPrivateKey valid_sk;
    static lbcrypto::LWECiphertext valid_ct;
    if (!inited) {
        try {
            cc.GenerateBinFHEContext(lbcrypto::TOY, lbcrypto::GINX);
            valid_sk = cc.KeyGen();
            cc.BTKeyGen(valid_sk);
            valid_ct = cc.Encrypt(valid_sk, 1);
            inited = true;
        } catch (const std::exception&) {
            return;
        }
    }

    const uint8_t api_id = data[0] % 8;
    const bool pass_null = (data[1] & 1u) != 0;

    lbcrypto::LWEPrivateKey sk = pass_null ? lbcrypto::LWEPrivateKey() : valid_sk;
    lbcrypto::LWECiphertext ct = pass_null ? lbcrypto::LWECiphertext() : valid_ct;

    try {
        switch (api_id) {
            case 0: {
                lbcrypto::LWEPlaintext m = 0;
                cc.Decrypt(sk, ct, &m);
                break;
            }
            case 1: {
                auto r = cc.EvalSign(ct);
                (void)r;
                break;
            }
            case 2: {
                lbcrypto::BinFHEContext fresh_cc;
                fresh_cc.GenerateBinFHEContext(lbcrypto::TOY, lbcrypto::GINX);
                fresh_cc.BTKeyGen(sk);
                break;
            }
            case 3: {
                auto r = cc.EvalNOT(ct);
                (void)r;
                break;
            }
            case 4: {
                auto r = cc.EvalDecomp(ct);
                (void)r;
                break;
            }
            case 5: {
                lbcrypto::LWECiphertext ct1 = pass_null ? std::make_shared<lbcrypto::LWECiphertextImpl>() : valid_ct;
                auto r = cc.EvalBinGate(lbcrypto::AND, ct1, ct);
                (void)r;
                break;
            }
            case 6: {
                auto r = cc.EvalFloor(ct);
                (void)r;
                break;
            }
            case 7:
            default: {
                std::vector<lbcrypto::NativeInteger> lut = {0, 1, 1, 0};
                auto r = cc.EvalFunc(ct, lut);
                (void)r;
                break;
            }
        }
        fb.recordValidInput();
    } catch (const std::exception&) {}
}

void fuzz_helib_bgv_api(const uint8_t* data, size_t size) {
    if (size < 1) return;
    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    const bool boot = (data[0] & 1u) != 0;
    try {
        if (boot) {
            std::vector<long> mvec = {7, 5, 9, 13};
            std::vector<long> gens = {2341, 3277, 911};
            std::vector<long> ords = {6, 4, 6};
            helib::Context ctx = helib::ContextBuilder<helib::BGV>()
                                     .m(4095)
                                     .p(2)
                                     .r(1)
                                     .gens(gens)
                                     .ords(ords)
                                     .bits(500)
                                     .c(2)
                                     .bootstrappable(true)
                                     .mvec(mvec)
                                     .build();
            helib::SecKey sk(ctx);
            sk.GenSecKey();
        } else {
            helib::Context ctx = helib::ContextBuilder<helib::BGV>().m(1023).p(2).r(1).bits(100).c(2).build();
            helib::SecKey sk(ctx);
            sk.GenSecKey();
        }
        fb.recordValidInput();
    } catch (const std::exception&) {}
}

void fuzz_seal_ckks_api(const uint8_t* data, size_t size) {
    if (size < 2) return;
    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    constexpr size_t slots = 16;
    std::vector<std::complex<double>> values(slots, {0.0, 0.0});
    for (size_t i = 0; i < slots; ++i) {
        uint8_t b = data[i % size];
        int exp = static_cast<int>(b) * 3 - 380;
        if (exp > 307) exp = 307;
        double sign = ((data[(i + 1) % size] & 1u) != 0) ? -1.0 : 1.0;
        double val = sign * std::pow(10.0, static_cast<double>(exp));
        if (std::isfinite(val)) values[i] = {val, 0.0};
    }
    try {
        seal::EncryptionParameters parms(seal::scheme_type::ckks);
        parms.set_poly_modulus_degree(slots << 1);
        parms.set_coeff_modulus(seal::CoeffModulus::Create(slots << 1, {40, 40, 40, 40}));
        seal::SEALContext context(parms, false, seal::sec_level_type::none);
        seal::CKKSEncoder encoder(context);
        seal::Plaintext plain;
        double delta = static_cast<double>(1 << 16);
        encoder.encode(values, context.first_parms_id(), delta, plain);
        fb.recordValidInput();
    } catch (const std::exception&) {}
}

void fuzz_tfhe_api(const uint8_t* data, size_t size) {
    if (size < 2) return;
    auto& fb = FeedbackContext::getInstance();
    fb.recordSupportedInput();

    const uint8_t api_id = data[0] % 4;
    const double alpha = 1e-6;

    switch (api_id) {
        case 0: {
            LweParams* p = new_LweParams(630, alpha, alpha);
            LweKey* k = new_LweKey(p);
            LweSample* s = new_LweSample(p);
            lweKeyGen(k);
            const Torus32 msgs[4] = {INT32_MAX, INT32_MIN, INT32_MAX / 2, INT32_MIN / 2};
            for (int it = 0; it < 200; ++it) {
                lweSymEncryptWithExternalNoise(s, msgs[it % 4], alpha, alpha, k);
            }
            delete_LweSample(s);
            delete_LweKey(k);
            delete_LweParams(p);
            break;
        }
        case 1: {
            LweParams* pin = new_LweParams(630, alpha, alpha);
            LweParams* pout = new_LweParams(630, alpha, alpha);
            LweKey* kin = new_LweKey(pin);
            LweKey* kout = new_LweKey(pout);
            lweKeyGen(kin);
            lweKeyGen(kout);
            LweKeySwitchKey* ks = new_LweKeySwitchKey(630, 8, 2, pout);
            lweCreateKeySwitchKey(ks, kin, kout);
            delete_LweKeySwitchKey(ks);
            delete_LweKey(kin);
            delete_LweKey(kout);
            delete_LweParams(pin);
            delete_LweParams(pout);
            break;
        }
        case 2: {
            TLweParams* tp = new_TLweParams(1024, 1, alpha, alpha);
            TGswParams* gp = new_TGswParams(3, 10, tp);
            TGswSample* gs = new_TGswSample(gp);
            int msg = 1024 + static_cast<int>(data[1]) * 16;
            tGswAddMuIntH(gs, msg, gp);
            delete_TGswSample(gs);
            delete_TGswParams(gp);
            delete_TLweParams(tp);
            break;
        }
        case 3:
        default: {
            int n_src = 630;
            int n_dst = (data[1] & 1u) ? 64 : 630;
            LweParams* p_src = new_LweParams(n_src, alpha, alpha);
            LweParams* p_dst = new_LweParams(n_dst, alpha, alpha);
            LweSample* src = new_LweSample(p_src);
            LweSample* dst = new_LweSample(p_dst);
            lweCopy(dst, src, p_src);
            delete_LweSample(dst);
            delete_LweSample(src);
            delete_LweParams(p_dst);
            delete_LweParams(p_src);
            break;
        }
    }
    fb.recordValidInput();
}

}

void run_api_fuzz(const std::string& library, const std::string& mode,
                  const uint8_t* data, size_t size) {
    if (library == "OpenFHE" && mode == "CKKS") {
        fuzz_openfhe_ckks_api(data, size);
    } else if (library == "OpenFHE" && mode == "TFHE") {
        fuzz_openfhe_binfhe_api(data, size);
    } else if ((library == "HELib" || library == "HElib") && mode == "BGV") {
        fuzz_helib_bgv_api(data, size);
    } else if (library == "SEAL" && mode == "CKKS") {
        fuzz_seal_ckks_api(data, size);
    } else if (library == "TFHE" && mode == "TFHE") {
        fuzz_tfhe_api(data, size);
    }
}

}
