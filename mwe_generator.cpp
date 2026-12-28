#include "mwe_generator.h"
#include "equivalence.h"
#include "native_executor.h"

#include <atomic>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>

namespace eidolon_mwe {

namespace {

std::atomic<uint64_t> g_mwe_counter{0};

std::string resolve_output_dir(const std::string& explicit_dir) {
    if (!explicit_dir.empty()) return explicit_dir;
    if (const char* env_dir = std::getenv("EIDOLON_MWE_DIR")) {
        if (env_dir[0] != '\0') return std::string(env_dir);
    }
    return ".";
}

std::string sanitize_cpp_comment(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        if (c == '\r' || c == '\n') c = ' ';
    }
    return out;
}

std::string sanitize_filename_token(const std::string& s) {
    std::string out;
    for (char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    return out.empty() ? "unknown" : out;
}

std::string next_mwe_path(const std::string& dir, const std::string& library, const std::string& mode) {
    uint64_t id = g_mwe_counter.fetch_add(1) + 1;
    std::filesystem::path p(dir);
    std::error_code ec;
    std::filesystem::create_directories(p, ec);
    std::ostringstream name;
    name << "mwe_" << sanitize_filename_token(library) << "_" << sanitize_filename_token(mode) << "_" << id << ".cpp";
    return (p / name.str()).string();
}

void write_results_header(std::ostream& out, const std::string& library, const std::string& mode,
                          const std::map<std::string, std::string>& results) {
    out << "// Auto-generated Eidolon Minimal Working Example (MWE)\n";
    out << "// Library: " << sanitize_cpp_comment(library) << " | Mode: " << sanitize_cpp_comment(mode) << "\n";
    out << "// Observed discrepancy:\n";
    for (const auto& kv : results) {
        out << "//   " << sanitize_cpp_comment(kv.first) << ": " << sanitize_cpp_comment(kv.second) << "\n";
    }
    out << "\n";
}

std::string format_i64_literal(int64_t v) {
    if (v == std::numeric_limits<int64_t>::min()) {
        return "(-9223372036854775807LL - 1)";
    }
    return std::to_string(v) + "LL";
}

std::string format_i64_vec(const std::vector<int64_t>& v) {
    std::ostringstream oss;
    oss << "{";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) oss << ", ";
        oss << format_i64_literal(v[i]);
    }
    oss << "}";
    return oss.str();
}

std::string format_double_literal(double v) {
    if (std::isnan(v)) {
        return "std::numeric_limits<double>::quiet_NaN()";
    }
    if (std::isinf(v)) {
        return (v > 0.0) ? "std::numeric_limits<double>::infinity()"
                         : "(-std::numeric_limits<double>::infinity())";
    }
    std::ostringstream oss;
    oss << std::setprecision(15) << v;
    return oss.str();
}

std::string format_double_vec(const std::vector<double>& v) {
    std::ostringstream oss;
    oss << "{";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) oss << ", ";
        oss << format_double_literal(v[i]);
    }
    oss << "}";
    return oss.str();
}

std::string escape_cpp_string(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20 || c >= 0x7f) {
            out.push_back('\\');
            out.push_back(static_cast<char>('0' + ((c >> 6) & 7)));
            out.push_back(static_cast<char>('0' + ((c >> 3) & 7)));
            out.push_back(static_cast<char>('0' + (c & 7)));
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

int64_t native_int_expected(const IntExpression& expr, int64_t p, bool symmetric) {
    if (p <= 0 || expr.coeffs.empty()) return 0;
    auto mod_p = [p](__int128 v) -> __int128 {
        __int128 r = v % p;
        return r < 0 ? r + p : r;
    };
    __int128 xm = mod_p(expr.x);
    __int128 acc = mod_p(expr.coeffs[0]);
    for (size_t i = 1; i < expr.coeffs.size(); ++i) {
        acc = mod_p(acc * xm + mod_p(expr.coeffs[i]));
    }
    if (expr.y_op == BivariateOp::AddY) acc = mod_p(acc + mod_p(expr.y));
    else if (expr.y_op == BivariateOp::MulY) acc = mod_p(acc * mod_p(expr.y));
    int64_t res = static_cast<int64_t>(acc);
    if (symmetric && res > p / 2) res -= p;
    return res;
}

double native_real_expected(const RealExpression& expr) {
    if (expr.coeffs.empty()) return 0.0;
    double acc = expr.coeffs[0];
    for (size_t i = 1; i < expr.coeffs.size(); ++i) acc = acc * expr.x + expr.coeffs[i];
    if (expr.y_op == BivariateOp::AddY) acc += expr.y;
    else if (expr.y_op == BivariateOp::MulY) acc *= expr.y;
    return acc;
}

}

std::string generate_int_mwe(
    const std::string& library,
    const std::string& mode,
    const IntExpression& raw_expr,
    int64_t plaintext_modulus,
    const std::map<std::string, std::string>& results,
    const std::string& output_dir) {
    if (library != "OpenFHE" && library != "SEAL" && library != "HELib" && library != "HElib" && library != "TFHE") {
        return "";
    }
    const std::string path = next_mwe_path(resolve_output_dir(output_dir), library, mode);
    std::ofstream out(path);
    if (!out.is_open()) return "";

    IntExpression expr = raw_expr;
    expr.coeffs = trim_leading_zeros(expr.coeffs);
    const int32_t rot = eidolon_expr::clamp_rot_steps(expr.rot_steps);
    FactoredIntPoly fac = factor_int_polynomial(expr.coeffs);
    const int64_t native_sym = native_int_expected(expr, plaintext_modulus, true);
    const int64_t native_pos = native_int_expected(expr, plaintext_modulus, false);

    write_results_header(out, library, mode, results);
    out << "// Expression: x = " << format_i64_literal(expr.x) << ", y = " << format_i64_literal(expr.y)
        << ", y_op = " << static_cast<int>(expr.y_op)
        << ", rot_steps = " << rot
        << ", plain_modulus = " << plaintext_modulus << "\n";
    out << "// Coeffs (descending): " << format_i64_vec(expr.coeffs) << "\n\n";

    if (library == "OpenFHE") {
        const size_t slots = (rot > 0) ? 8u : 1u;
        out << "#include \"openfhe.h\"\n"
            << "#include <cstdint>\n#include <iostream>\n#include <vector>\n\n"
            << "using namespace lbcrypto;\n\n"
            << "static int64_t sym_mod(int64_t v, int64_t p) {\n"
            << "    int64_t r = v % p; if (r < 0) r += p; return (r > p / 2) ? r - p : r;\n"
            << "}\n\n"
            << "int main() {\n"
            << (mode == "BGV" ? "    CCParams<CryptoContextBGVRNS> params;\n"
                              : "    CCParams<CryptoContextBFVRNS> params;\n")
            << "    const int64_t P = " << plaintext_modulus << "LL;\n"
            << "    const size_t SLOTS = " << slots << "u;\n"
            << "    const int32_t ROT = " << rot << ";\n"
            << "    params.SetPlaintextModulus(P);\n"
            << "    params.SetMultiplicativeDepth(2);\n"
            << "    auto cc = GenCryptoContext(params);\n"
            << "    cc->Enable(PKE); cc->Enable(KEYSWITCH); cc->Enable(LEVELEDSHE);\n"
            << "    auto kp = cc->KeyGen();\n"
            << "    cc->EvalMultKeyGen(kp.secretKey);\n"
            << "    cc->EvalRotateKeyGen(kp.secretKey, {1, 2, 3});\n\n"
            << "    const int64_t x = " << format_i64_literal(expr.x) << ", y = " << format_i64_literal(expr.y) << ";\n"
            << "    const int64_t native_expected = " << format_i64_literal(native_sym) << ";\n"
            << "    const std::vector<int64_t> coeffs = " << format_i64_vec(expr.coeffs) << ";\n"
            << "    const std::vector<int64_t> even_c = " << format_i64_vec(fac.even_in_x2) << ";\n"
            << "    const std::vector<int64_t> odd_c  = " << format_i64_vec(fac.odd_in_x2) << ";\n"
            << "    auto pt_all = [&](int64_t v) { return cc->MakePackedPlaintext(std::vector<int64_t>(SLOTS, sym_mod(v, P))); };\n"
            << "    auto enc_all = [&](int64_t v) { return cc->Encrypt(kp.publicKey, pt_all(v)); };\n"
            << "    auto enc_slot = [&](int64_t v, int32_t s) { std::vector<int64_t> vec(SLOTS, 0); vec[s] = sym_mod(v, P); return cc->Encrypt(kp.publicKey, cc->MakePackedPlaintext(vec)); };\n"
            << "    auto dec = [&](const Ciphertext<DCRTPoly>& ct) { Plaintext p; cc->Decrypt(kp.secretKey, ct, &p); p->SetLength(1); return p->GetPackedValue()[0]; };\n"
            << "    auto horner = [&](const Ciphertext<DCRTPoly>& cx, const std::vector<int64_t>& c) {\n"
            << "        auto r = enc_all(c[0]);\n"
            << "        for (size_t i = 1; i < c.size(); ++i) { r = cc->EvalMult(r, cx); if (sym_mod(c[i], P) != 0) r = cc->EvalAdd(r, pt_all(c[i])); }\n"
            << "        return r;\n"
            << "    };\n\n"
            << "    auto ct_x = enc_slot(x, ROT), ct_y = enc_slot(y, ROT);\n"
            << "    // 1. Horner form (rotates inputs BEFORE evaluation)\n"
            << "    auto ct_x_hor = (ROT > 0) ? cc->EvalRotate(ct_x, ROT) : ct_x;\n"
            << "    auto ct_y_hor = (ROT > 0) ? cc->EvalRotate(ct_y, ROT) : ct_y;\n"
            << "    auto ct_hor = horner(ct_x_hor, coeffs);\n"
            << "    // 2. Standard form (rotates output AFTER evaluation)\n"
            << "    auto ct_std = enc_all(coeffs.back());\n"
            << "    if (coeffs.size() > 1) {\n"
            << "        auto xp = ct_x;\n"
            << "        for (int i = static_cast<int>(coeffs.size()) - 2; i >= 0; --i) {\n"
            << "            if (sym_mod(coeffs[i], P) != 0) ct_std = cc->EvalAdd(ct_std, cc->EvalMult(pt_all(coeffs[i]), xp));\n"
            << "            if (i > 0) xp = cc->EvalMult(xp, ct_x);\n"
            << "        }\n"
            << "    }\n"
            << "    // 3. Factored form\n";
        if (fac.has_algebraic_factors()) {
            out << "    const std::vector<int64_t> roots = " << format_i64_vec(fac.linear_roots) << ";\n"
                << "    const std::vector<int64_t> rem_c = " << format_i64_vec(fac.remainder) << ";\n"
                << "    std::vector<Ciphertext<DCRTPoly>> factors;\n"
                << "    for (int64_t r : roots) factors.push_back(sym_mod(-r, P) == 0 ? ct_x : cc->EvalAdd(ct_x, pt_all(-r)));\n"
                << "    if (!(rem_c.size() == 1 && rem_c[0] == 1)) factors.push_back(horner(ct_x, rem_c));\n"
                << "    while (factors.size() > 1) {\n"
                << "        std::vector<Ciphertext<DCRTPoly>> next;\n"
                << "        for (size_t i = 0; i + 1 < factors.size(); i += 2) next.push_back(cc->EvalMult(factors[i], factors[i + 1]));\n"
                << "        if (factors.size() % 2 == 1) next.push_back(factors.back());\n"
                << "        factors = std::move(next);\n"
                << "    }\n"
                << "    auto ct_fac = factors[0];\n"
                << "    const int64_t fac_scale = sym_mod(" << format_i64_literal(fac.scale) << ", P);\n"
                << "    if (fac_scale == 0) ct_fac = enc_all(0);\n"
                << "    else if (fac_scale != 1) ct_fac = cc->EvalMult(ct_fac, pt_all(fac_scale));\n";
        } else {
            out << "    auto ct_x2 = cc->EvalSquare(ct_x);\n"
                << "    auto ct_fac = horner(ct_x2, even_c);\n"
                << "    if (!odd_c.empty()) ct_fac = cc->EvalAdd(ct_fac, cc->EvalMult(horner(ct_x2, odd_c), ct_x));\n";
        }
        if (expr.y_op == BivariateOp::AddY) {
            out << "    ct_hor = cc->EvalAdd(ct_hor, ct_y_hor); ct_std = cc->EvalAdd(ct_std, ct_y); ct_fac = cc->EvalAdd(ct_fac, ct_y);\n";
        } else if (expr.y_op == BivariateOp::MulY) {
            out << "    ct_hor = cc->EvalMult(ct_hor, ct_y_hor); ct_std = cc->EvalMult(ct_std, ct_y); ct_fac = cc->EvalMult(ct_fac, ct_y);\n";
        }
        out << "    if (ROT > 0) { ct_std = cc->EvalRotate(ct_std, ROT); ct_fac = cc->EvalRotate(ct_fac, ROT); }\n"
            << "    int64_t v_std = dec(ct_std), v_hor = dec(ct_hor), v_fac = dec(ct_fac);\n"
            << "    std::cout << \"Native=\" << native_expected << \" Standard=\" << v_std << \" Horner=\" << v_hor << \" Factored=\" << v_fac << std::endl;\n"
            << "    return (v_std == native_expected && v_hor == native_expected && v_fac == native_expected) ? 0 : 1;\n}\n";
    } else if (library == "SEAL") {
        const bool is_bgv = (mode == "BGV");
        const int32_t eff_rot = is_bgv ? rot : 0;
        const bool batched = (is_bgv && eff_rot > 0);
        out << "#include \"seal/seal.h\"\n"
            << "#include <cstdint>\n#include <iostream>\n#include <vector>\n\n"
            << "using namespace seal;\n\n"
            << "static uint64_t pos_mod(int64_t v, uint64_t p) {\n"
            << "    __int128 m = static_cast<__int128>(v) % p; if (m < 0) m += p; return static_cast<uint64_t>(m);\n"
            << "}\n\n"
            << "int main() {\n"
            << "    const uint64_t P = " << plaintext_modulus << "ULL;\n"
            << "    const int32_t ROT = " << eff_rot << ";\n"
            << "    EncryptionParameters parms(" << (is_bgv ? "scheme_type::bgv" : "scheme_type::bfv") << ");\n"
            << "    parms.set_poly_modulus_degree(8192);\n"
            << "    parms.set_coeff_modulus(CoeffModulus::BFVDefault(8192, sec_level_type::tc128));\n"
            << "    parms.set_plain_modulus(P);\n"
            << "    SEALContext ctx(parms);\n"
            << "    KeyGenerator kg(ctx);\n"
            << "    PublicKey pk; kg.create_public_key(pk);\n"
            << "    RelinKeys rk; kg.create_relin_keys(rk);\n"
            << "    Encryptor enc(ctx, pk); Evaluator eval(ctx); Decryptor dec(ctx, kg.secret_key());\n";
        if (batched) {
            out << "    BatchEncoder batch(ctx);\n"
                << "    GaloisKeys gk; kg.create_galois_keys(std::vector<int>{1, 2, 3}, gk);\n"
                << "    auto pt_all = [&](int64_t v) { Plaintext p; batch.encode(std::vector<uint64_t>(batch.slot_count(), pos_mod(v, P)), p); return p; };\n"
                << "    auto enc_all = [&](int64_t v) { Ciphertext c; enc.encrypt(pt_all(v), c); return c; };\n"
                << "    auto enc_slot = [&](int64_t v, int32_t s) { std::vector<uint64_t> vec(batch.slot_count(), 0); vec[s] = pos_mod(v, P); Plaintext p; batch.encode(vec, p); Ciphertext c; enc.encrypt(p, c); return c; };\n"
                << "    auto dec_val = [&](const Ciphertext& c) -> int64_t { Plaintext p; dec.decrypt(c, p); std::vector<uint64_t> d; batch.decode(p, d); int64_t r = static_cast<int64_t>(d[0]); return (r > static_cast<int64_t>(P / 2)) ? r - static_cast<int64_t>(P) : r; };\n";
        } else {
            out << "    auto pt_all = [&](int64_t v) { uint64_t u = pos_mod(v, P); return Plaintext(util::uint_to_hex_string(&u, std::size_t(1))); };\n"
                << "    auto enc_all = [&](int64_t v) { Ciphertext c; enc.encrypt(pt_all(v), c); return c; };\n"
                << "    auto enc_slot = [&](int64_t v, int32_t) { return enc_all(v); };\n"
                << "    auto dec_val = [&](const Ciphertext& c) -> int64_t { Plaintext p; dec.decrypt(c, p); int64_t r = static_cast<int64_t>(std::stoull(p.to_string(), nullptr, 16)); "
                << (is_bgv ? "return (r > static_cast<int64_t>(P / 2)) ? r - static_cast<int64_t>(P) : r;" : "return r;")
                << " };\n";
        }
        out << "    const int64_t x = " << format_i64_literal(expr.x) << ", y = " << format_i64_literal(expr.y) << ";\n"
            << "    const int64_t native_expected = " << format_i64_literal(is_bgv ? native_sym : native_pos) << ";\n"
            << "    const std::vector<int64_t> coeffs = " << format_i64_vec(expr.coeffs) << ";\n"
            << "    const std::vector<int64_t> even_c = " << format_i64_vec(fac.even_in_x2) << ";\n"
            << "    const std::vector<int64_t> odd_c  = " << format_i64_vec(fac.odd_in_x2) << ";\n"
            << "    auto horner = [&](const Ciphertext& cx, const std::vector<int64_t>& c) {\n"
            << "        Ciphertext r = enc_all(c[0]);\n"
            << "        for (size_t i = 1; i < c.size(); ++i) {\n"
            << "            eval.multiply_inplace(r, cx); eval.relinearize_inplace(r, rk);\n"
            << "            if (pos_mod(c[i], P) != 0) eval.add_plain_inplace(r, pt_all(c[i]));\n"
            << "        }\n"
            << "        return r;\n"
            << "    };\n"
            << "    Ciphertext ct_x = enc_slot(x, ROT), ct_y = enc_slot(y, ROT);\n"
            << "    Ciphertext ct_x_hor = ct_x, ct_y_hor = ct_y;\n";
        if (batched) {
            out << "    eval.rotate_rows_inplace(ct_x_hor, ROT, gk);\n"
                << "    eval.rotate_rows_inplace(ct_y_hor, ROT, gk);\n";
        }
        out << "    Ciphertext ct_hor = horner(ct_x_hor, coeffs);\n"
            << "    Ciphertext ct_std = enc_all(coeffs.back());\n"
            << "    if (coeffs.size() > 1) {\n"
            << "        Ciphertext xp = ct_x;\n"
            << "        for (int i = static_cast<int>(coeffs.size()) - 2; i >= 0; --i) {\n"
            << "            if (pos_mod(coeffs[i], P) != 0) { Ciphertext t; eval.multiply_plain(xp, pt_all(coeffs[i]), t); eval.add_inplace(ct_std, t); }\n"
            << "            if (i > 0) { eval.multiply_inplace(xp, ct_x); eval.relinearize_inplace(xp, rk); }\n"
            << "        }\n"
            << "    }\n"
            << "    Ciphertext ct_x2; eval.square(ct_x, ct_x2); eval.relinearize_inplace(ct_x2, rk);\n"
            << "    Ciphertext ct_fac = horner(ct_x2, even_c);\n"
            << "    if (!odd_c.empty()) { Ciphertext od = horner(ct_x2, odd_c); eval.multiply_inplace(od, ct_x); eval.relinearize_inplace(od, rk); eval.add_inplace(ct_fac, od); }\n";
        if (expr.y_op == BivariateOp::AddY) {
            out << "    eval.add_inplace(ct_hor, ct_y_hor); eval.add_inplace(ct_std, ct_y); eval.add_inplace(ct_fac, ct_y);\n";
        } else if (expr.y_op == BivariateOp::MulY) {
            out << "    eval.multiply_inplace(ct_hor, ct_y_hor); eval.relinearize_inplace(ct_hor, rk);\n"
                << "    eval.multiply_inplace(ct_std, ct_y); eval.relinearize_inplace(ct_std, rk);\n"
                << "    eval.multiply_inplace(ct_fac, ct_y); eval.relinearize_inplace(ct_fac, rk);\n";
        }
        if (batched) {
            out << "    eval.rotate_rows_inplace(ct_std, ROT, gk);\n"
                << "    eval.rotate_rows_inplace(ct_fac, ROT, gk);\n";
        }
        out << "    int64_t v_std = dec_val(ct_std), v_hor = dec_val(ct_hor), v_fac = dec_val(ct_fac);\n"
            << "    std::cout << \"Native=\" << native_expected << \" Standard=\" << v_std << \" Horner=\" << v_hor << \" Factored=\" << v_fac << std::endl;\n"
            << "    return (v_std == native_expected && v_hor == native_expected && v_fac == native_expected) ? 0 : 1;\n}\n";
    } else if (library == "HELib" || library == "HElib") {
        out << "#include <helib/helib.h>\n"
            << "#include <cstdint>\n#include <iostream>\n#include <vector>\n\n"
            << "int main() {\n"
            << "    const long P = " << plaintext_modulus << "L;\n"
            << "    const int32_t ROT = " << rot << ";\n"
            << "    helib::Context ctx = helib::ContextBuilder<helib::BGV>().m(8191).p(P).r(1).bits(500).c(2).build();\n"
            << "    helib::SecKey sk(ctx); sk.GenSecKey(); helib::addSome1DMatrices(sk);\n"
            << "    const helib::PubKey& pk = sk;\n"
            << "    const helib::EncryptedArray& ea = ctx.getEA();\n"
            << "    const long nslots = ea.size();\n"
            << "    const int64_t x = " << format_i64_literal(expr.x) << ", y = " << format_i64_literal(expr.y) << ";\n"
            << "    const int64_t native_expected = " << format_i64_literal(native_sym) << ";\n"
            << "    const std::vector<int64_t> coeffs = " << format_i64_vec(expr.coeffs) << ";\n"
            << "    const std::vector<int64_t> even_c = " << format_i64_vec(fac.even_in_x2) << ";\n"
            << "    const std::vector<int64_t> odd_c  = " << format_i64_vec(fac.odd_in_x2) << ";\n"
            << "    auto mod_p = [&](int64_t v) { long r = static_cast<long>(v % P); return r < 0 ? r + P : r; };\n"
            << "    auto enc_all = [&](int64_t v) { helib::Ptxt<helib::BGV> p(ctx); long m = mod_p(v); for (long i = 0; i < nslots; ++i) p[i] = m; helib::Ctxt c(pk); pk.Encrypt(c, p); return c; };\n"
            << "    auto enc_slot = [&](int64_t v, int32_t s) { helib::Ptxt<helib::BGV> p(ctx); for (long i = 0; i < nslots; ++i) p[i] = 0; p[s] = mod_p(v); helib::Ctxt c(pk); pk.Encrypt(c, p); return c; };\n"
            << "    auto dec = [&](const helib::Ctxt& c) { helib::Ptxt<helib::BGV> p(ctx); sk.Decrypt(p, c); long r = (static_cast<long>(p[0]) % P + P) % P; return (r > P / 2) ? r - P : r; };\n"
            << "    auto horner = [&](const helib::Ctxt& cx, const std::vector<int64_t>& c) {\n"
            << "        helib::Ctxt r = enc_all(c[0]);\n"
            << "        for (size_t i = 1; i < c.size(); ++i) { r.multiplyBy(cx); if (mod_p(c[i]) != 0) r.addConstant(NTL::ZZX(mod_p(c[i]))); }\n"
            << "        return r;\n"
            << "    };\n"
            << "    helib::Ctxt ct_x = enc_slot(x, ROT), ct_y = enc_slot(y, ROT);\n"
            << "    helib::Ctxt ct_x_hor = ct_x, ct_y_hor = ct_y;\n"
            << "    if (ROT > 0) { ea.rotate(ct_x_hor, -ROT); ea.rotate(ct_y_hor, -ROT); }\n"
            << "    helib::Ctxt ct_hor = horner(ct_x_hor, coeffs);\n"
            << "    helib::Ctxt ct_std = enc_all(coeffs.back());\n"
            << "    if (coeffs.size() > 1) {\n"
            << "        helib::Ctxt xp = ct_x;\n"
            << "        for (int i = static_cast<int>(coeffs.size()) - 2; i >= 0; --i) {\n"
            << "            if (mod_p(coeffs[i]) != 0) { helib::Ctxt t = xp; t.multByConstant(NTL::ZZX(mod_p(coeffs[i]))); ct_std += t; }\n"
            << "            if (i > 0) xp.multiplyBy(ct_x);\n"
            << "        }\n"
            << "    }\n"
            << "    helib::Ctxt ct_x2 = ct_x; ct_x2.square();\n"
            << "    helib::Ctxt ct_fac = horner(ct_x2, even_c);\n"
            << "    if (!odd_c.empty()) { helib::Ctxt od = horner(ct_x2, odd_c); od.multiplyBy(ct_x); ct_fac += od; }\n";
        if (expr.y_op == BivariateOp::AddY) {
            out << "    ct_hor += ct_y_hor; ct_std += ct_y; ct_fac += ct_y;\n";
        } else if (expr.y_op == BivariateOp::MulY) {
            out << "    ct_hor.multiplyBy(ct_y_hor); ct_std.multiplyBy(ct_y); ct_fac.multiplyBy(ct_y);\n";
        }
        out << "    if (ROT > 0) { ea.rotate(ct_std, -ROT); ea.rotate(ct_fac, -ROT); }\n"
            << "    long v_std = dec(ct_std), v_hor = dec(ct_hor), v_fac = dec(ct_fac);\n"
            << "    std::cout << \"Native=\" << native_expected << \" Standard=\" << v_std << \" Horner=\" << v_hor << \" Factored=\" << v_fac << std::endl;\n"
            << "    return (v_std == native_expected && v_hor == native_expected && v_fac == native_expected) ? 0 : 1;\n}\n";
    } else {
        out << "#include <tfhe/tfhe.h>\n#include <cstdint>\n#include <iostream>\n\n"
            << "int main() {\n"
            << "    auto* params = new_default_gate_bootstrapping_parameters(110);\n"
            << "    auto* sk = new_random_gate_bootstrapping_secret_keyset(params);\n"
            << "    auto* ct = new_LweSample(params->in_out_params);\n"
            << "    bootsSymEncrypt(ct, " << (native_pos & 1) << ", sk);\n"
            << "    int got = bootsSymDecrypt(ct, sk);\n"
            << "    std::cout << \"Native=\" << " << format_i64_literal(native_sym) << " << \" TFHE_LSB=\" << got << std::endl;\n"
            << "    delete_LweSample(ct);\n"
            << "    delete_gate_bootstrapping_secret_keyset(sk);\n"
            << "    delete_gate_bootstrapping_parameters(params);\n"
            << "    return (got == " << (native_pos & 1) << ") ? 0 : 1;\n}\n";
    }
    return path;
}

std::string generate_real_mwe(
    const std::string& library,
    const std::string& mode,
    const RealExpression& raw_expr,
    const std::map<std::string, std::string>& results,
    const std::string& output_dir) {
    if (library != "OpenFHE" && library != "SEAL" && library != "HELib" && library != "HElib") {
        return "";
    }
    const std::string path = next_mwe_path(resolve_output_dir(output_dir), library, mode);
    std::ofstream out(path);
    if (!out.is_open()) return "";

    RealExpression expr = raw_expr;
    expr.coeffs = trim_leading_zeros(expr.coeffs);
    const int32_t rot = eidolon_expr::clamp_rot_steps(expr.rot_steps);
    FactoredRealPoly fac = factor_real_polynomial(expr.coeffs);
    const double native_exp = native_real_expected(expr);

    write_results_header(out, library, mode, results);
    out << std::setprecision(15);
    out << "// Expression: x = " << format_double_literal(expr.x) << ", y = " << format_double_literal(expr.y)
        << ", y_op = " << static_cast<int>(expr.y_op)
        << ", rot_steps = " << rot << "\n";
    out << "// Coeffs (descending): " << format_double_vec(expr.coeffs) << "\n\n";

    if (library == "OpenFHE") {
        const size_t slots = (rot > 0) ? 8u : 1u;
        out << "#include \"openfhe.h\"\n#include <cmath>\n#include <iostream>\n#include <limits>\n#include <vector>\n\n"
            << "using namespace lbcrypto;\n\n"
            << "int main() {\n"
            << "    const size_t SLOTS = " << slots << "u;\n"
            << "    const int32_t ROT = " << rot << ";\n"
            << "    CCParams<CryptoContextCKKSRNS> params;\n"
            << "    params.SetMultiplicativeDepth(4);\n"
            << "    params.SetScalingModSize(50);\n"
            << "    params.SetBatchSize(8);\n"
            << "    auto cc = GenCryptoContext(params);\n"
            << "    cc->Enable(PKE); cc->Enable(KEYSWITCH); cc->Enable(LEVELEDSHE);\n"
            << "    auto kp = cc->KeyGen();\n"
            << "    cc->EvalMultKeyGen(kp.secretKey);\n"
            << "    cc->EvalRotateKeyGen(kp.secretKey, {1, 2, 3});\n"
            << "    const double x = " << format_double_literal(expr.x) << ", y = " << format_double_literal(expr.y) << ";\n"
            << "    const double native_expected = " << format_double_literal(native_exp) << ";\n"
            << "    const std::vector<double> coeffs = " << format_double_vec(expr.coeffs) << ";\n"
            << "    const std::vector<double> even_c = " << format_double_vec(fac.even_in_x2) << ";\n"
            << "    const std::vector<double> odd_c  = " << format_double_vec(fac.odd_in_x2) << ";\n"
            << "    auto enc_all = [&](double v) { return cc->Encrypt(kp.publicKey, cc->MakeCKKSPackedPlaintext(std::vector<double>(SLOTS, v))); };\n"
            << "    auto enc_slot = [&](double v, int32_t s) { std::vector<double> vec(SLOTS, 0.0); vec[s] = v; return cc->Encrypt(kp.publicKey, cc->MakeCKKSPackedPlaintext(vec)); };\n"
            << "    auto dec = [&](const Ciphertext<DCRTPoly>& ct) { Plaintext p; cc->Decrypt(kp.secretKey, ct, &p); p->SetLength(1); return p->GetRealPackedValue()[0]; };\n"
            << "    auto horner = [&](const Ciphertext<DCRTPoly>& cx, const std::vector<double>& c) {\n"
            << "        if (c.size() == 1) return enc_all(c[0]);\n"
            << "        auto r = (std::abs(c[0] - 1.0) <= 1e-12) ? cx : cc->Rescale(cc->EvalMult(cx, c[0]));\n"
            << "        if (c[1] != 0.0) r = cc->EvalAdd(r, c[1]);\n"
            << "        for (size_t i = 2; i < c.size(); ++i) { r = cc->Rescale(cc->EvalMult(r, cx)); if (c[i] != 0.0) r = cc->EvalAdd(r, c[i]); }\n"
            << "        return r;\n"
            << "    };\n"
            << "    auto ct_x = enc_slot(x, ROT), ct_y = enc_slot(y, ROT);\n"
            << "    auto ct_x_hor = (ROT > 0) ? cc->EvalRotate(ct_x, ROT) : ct_x;\n"
            << "    auto ct_y_hor = (ROT > 0) ? cc->EvalRotate(ct_y, ROT) : ct_y;\n"
            << "    auto ct_hor = horner(ct_x_hor, coeffs);\n"
            << "    Ciphertext<DCRTPoly> ct_std;\n"
            << "    bool has_std = false; auto xp = ct_x;\n"
            << "    for (int i = static_cast<int>(coeffs.size()) - 2; i >= 0; --i) {\n"
            << "        if (coeffs[i] != 0.0) { auto t = (std::abs(coeffs[i] - 1.0) <= 1e-12) ? xp : cc->Rescale(cc->EvalMult(xp, coeffs[i])); ct_std = has_std ? cc->EvalAdd(ct_std, t) : t; has_std = true; }\n"
            << "        if (i > 0) xp = cc->Rescale(cc->EvalMult(xp, ct_x));\n"
            << "    }\n"
            << "    ct_std = has_std ? (coeffs.back() != 0.0 ? cc->EvalAdd(ct_std, coeffs.back()) : ct_std) : enc_all(coeffs.back());\n"
            << "    auto ct_x2 = cc->Rescale(cc->EvalSquare(ct_x));\n"
            << "    auto ct_fac = horner(ct_x2, even_c);\n"
            << "    if (!odd_c.empty()) ct_fac = cc->EvalAdd(ct_fac, cc->Rescale(cc->EvalMult(horner(ct_x2, odd_c), ct_x)));\n";
        if (expr.y_op == BivariateOp::AddY) {
            out << "    ct_hor = cc->EvalAdd(ct_hor, ct_y_hor); ct_std = cc->EvalAdd(ct_std, ct_y); ct_fac = cc->EvalAdd(ct_fac, ct_y);\n";
        } else if (expr.y_op == BivariateOp::MulY) {
            out << "    ct_hor = cc->Rescale(cc->EvalMult(ct_hor, ct_y_hor)); ct_std = cc->Rescale(cc->EvalMult(ct_std, ct_y)); ct_fac = cc->Rescale(cc->EvalMult(ct_fac, ct_y));\n";
        }
        out << "    if (ROT > 0) { ct_std = cc->EvalRotate(ct_std, ROT); ct_fac = cc->EvalRotate(ct_fac, ROT); }\n"
            << "    double v_std = dec(ct_std), v_hor = dec(ct_hor), v_fac = dec(ct_fac);\n"
            << "    std::cout << \"Native=\" << native_expected << \" Standard=\" << v_std << \" Horner=\" << v_hor << \" Factored=\" << v_fac << std::endl;\n"
            << "    double tol = std::max(0.5, 1e-2 * std::abs(native_expected));\n"
            << "    return (std::abs(v_std - native_expected) <= tol && std::abs(v_hor - native_expected) <= tol && std::abs(v_fac - native_expected) <= tol) ? 0 : 1;\n}\n";
    } else if (library == "SEAL") {
        out << "#include \"seal/seal.h\"\n#include <cmath>\n#include <iostream>\n#include <limits>\n#include <vector>\n\n"
            << "using namespace seal;\n\n"
            << "int main() {\n"
            << "    const int32_t ROT = " << rot << ";\n"
            << "    EncryptionParameters parms(scheme_type::ckks);\n"
            << "    parms.set_poly_modulus_degree(8192);\n"
            << "    parms.set_coeff_modulus(CoeffModulus::Create(8192, {50, 35, 35, 35, 50}));\n"
            << "    double scale = std::pow(2.0, 35);\n"
            << "    SEALContext ctx(parms);\n"
            << "    KeyGenerator kg(ctx);\n"
            << "    PublicKey pk; kg.create_public_key(pk);\n"
            << "    RelinKeys rk; kg.create_relin_keys(rk);\n"
            << "    GaloisKeys gk; kg.create_galois_keys(std::vector<int>{1, 2, 3}, gk);\n"
            << "    Encryptor enc(ctx, pk); Evaluator eval(ctx); Decryptor dec(ctx, kg.secret_key());\n"
            << "    CKKSEncoder ckks(ctx);\n"
            << "    auto mul_rs = [&](Ciphertext a, Ciphertext b) {\n"
            << "        auto ia = ctx.get_context_data(a.parms_id())->chain_index();\n"
            << "        auto ib = ctx.get_context_data(b.parms_id())->chain_index();\n"
            << "        if (ia > ib) eval.mod_switch_to_inplace(a, b.parms_id()); else if (ib > ia) eval.mod_switch_to_inplace(b, a.parms_id());\n"
            << "        Ciphertext o; eval.multiply(a, b, o); eval.relinearize_inplace(o, rk); eval.rescale_to_next_inplace(o); o.scale() = scale; return o;\n"
            << "    };\n"
            << "    auto mul_pt = [&](const Ciphertext& a, double v) {\n"
            << "        if (std::abs(v - 1.0) <= 1e-12) return a;\n"
            << "        Plaintext p; ckks.encode(v, scale, p); eval.mod_switch_to_inplace(p, a.parms_id());\n"
            << "        Ciphertext o; eval.multiply_plain(a, p, o); eval.rescale_to_next_inplace(o); o.scale() = scale; return o;\n"
            << "    };\n"
            << "    auto add_pt = [&](Ciphertext a, double v) {\n"
            << "        if (v == 0.0) return a;\n"
            << "        Plaintext p; ckks.encode(v, a.scale(), p); eval.mod_switch_to_inplace(p, a.parms_id());\n"
            << "        eval.add_plain_inplace(a, p); return a;\n"
            << "    };\n"
            << "    auto add_al = [&](Ciphertext a, Ciphertext b) {\n"
            << "        auto ia = ctx.get_context_data(a.parms_id())->chain_index();\n"
            << "        auto ib = ctx.get_context_data(b.parms_id())->chain_index();\n"
            << "        if (ia > ib) eval.mod_switch_to_inplace(a, b.parms_id()); else if (ib > ia) eval.mod_switch_to_inplace(b, a.parms_id());\n"
            << "        a.scale() = scale; b.scale() = scale; Ciphertext o; eval.add(a, b, o); return o;\n"
            << "    };\n"
            << "    auto enc_all = [&](double v) { Plaintext p; ckks.encode(v, scale, p); Ciphertext c; enc.encrypt(p, c); return c; };\n"
            << "    auto enc_slot = [&](double v, int32_t s) { if (s == 0) return enc_all(v); std::vector<double> vec(ckks.slot_count(), 0.0); vec[s] = v; Plaintext p; ckks.encode(vec, scale, p); Ciphertext c; enc.encrypt(p, c); return c; };\n"
            << "    auto dec_d = [&](const Ciphertext& c) { Plaintext p; dec.decrypt(c, p); std::vector<double> v; ckks.decode(p, v); return v[0]; };\n"
            << "    auto horner = [&](const Ciphertext& cx, const std::vector<double>& c) {\n"
            << "        if (c.size() == 1) return enc_all(c[0]);\n"
            << "        Ciphertext r = add_pt(mul_pt(cx, c[0]), c[1]);\n"
            << "        for (size_t i = 2; i < c.size(); ++i) r = add_pt(mul_rs(r, cx), c[i]);\n"
            << "        return r;\n"
            << "    };\n"
            << "    const double x = " << format_double_literal(expr.x) << ", y = " << format_double_literal(expr.y) << ";\n"
            << "    const double native_expected = " << format_double_literal(native_exp) << ";\n"
            << "    const std::vector<double> coeffs = " << format_double_vec(expr.coeffs) << ";\n"
            << "    const std::vector<double> even_c = " << format_double_vec(fac.even_in_x2) << ";\n"
            << "    const std::vector<double> odd_c  = " << format_double_vec(fac.odd_in_x2) << ";\n"
            << "    Ciphertext ct_x = enc_slot(x, ROT), ct_y = enc_slot(y, ROT);\n"
            << "    Ciphertext ct_x_hor = ct_x, ct_y_hor = ct_y;\n"
            << "    if (ROT > 0) { eval.rotate_vector_inplace(ct_x_hor, ROT, gk); eval.rotate_vector_inplace(ct_y_hor, ROT, gk); }\n"
            << "    Ciphertext ct_hor = horner(ct_x_hor, coeffs);\n"
            << "    Ciphertext ct_std = enc_all(coeffs.back());\n"
            << "    if (coeffs.size() > 1) {\n"
            << "        Ciphertext xp = ct_x;\n"
            << "        for (int i = static_cast<int>(coeffs.size()) - 2; i >= 0; --i) {\n"
            << "            if (coeffs[i] != 0.0) ct_std = add_al(ct_std, mul_pt(xp, coeffs[i]));\n"
            << "            if (i > 0) xp = mul_rs(xp, ct_x);\n"
            << "        }\n"
            << "    }\n"
            << "    Ciphertext ct_x2 = mul_rs(ct_x, ct_x);\n"
            << "    Ciphertext ct_fac = horner(ct_x2, even_c);\n"
            << "    if (!odd_c.empty()) ct_fac = add_al(ct_fac, mul_rs(horner(ct_x2, odd_c), ct_x));\n";
        if (expr.y_op == BivariateOp::AddY) {
            out << "    ct_hor = add_al(ct_hor, ct_y_hor); ct_std = add_al(ct_std, ct_y); ct_fac = add_al(ct_fac, ct_y);\n";
        } else if (expr.y_op == BivariateOp::MulY) {
            out << "    ct_hor = mul_rs(ct_hor, ct_y_hor); ct_std = mul_rs(ct_std, ct_y); ct_fac = mul_rs(ct_fac, ct_y);\n";
        }
        out << "    if (ROT > 0) { eval.rotate_vector_inplace(ct_std, ROT, gk); eval.rotate_vector_inplace(ct_fac, ROT, gk); }\n"
            << "    double v_std = dec_d(ct_std), v_hor = dec_d(ct_hor), v_fac = dec_d(ct_fac);\n"
            << "    std::cout << \"Native=\" << native_expected << \" Standard=\" << v_std << \" Horner=\" << v_hor << \" Factored=\" << v_fac << std::endl;\n"
            << "    double tol = std::max(0.5, 1e-2 * std::abs(native_expected));\n"
            << "    return (std::abs(v_std - native_expected) <= tol && std::abs(v_hor - native_expected) <= tol && std::abs(v_fac - native_expected) <= tol) ? 0 : 1;\n}\n";
    } else {
        out << "#include <helib/helib.h>\n#include <cmath>\n#include <iostream>\n#include <limits>\n#include <vector>\n\n"
            << "int main() {\n"
            << "    const int32_t ROT = " << rot << ";\n"
            << "    helib::Context ctx = helib::ContextBuilder<helib::CKKS>().m(16384).bits(119).precision(20).c(2).build();\n"
            << "    helib::SecKey sk(ctx); sk.GenSecKey(); helib::addSome1DMatrices(sk);\n"
            << "    long nslots = ctx.getNSlots();\n"
            << "    auto enc_all = [&](double v) { helib::Ctxt c(sk); helib::PtxtArray(ctx, std::vector<double>(nslots, v)).encrypt(c); return c; };\n"
            << "    auto enc_slot = [&](double v, int32_t s) { std::vector<double> vec(nslots, 0.0); vec[s] = v; helib::Ctxt c(sk); helib::PtxtArray(ctx, vec).encrypt(c); return c; };\n"
            << "    auto dec = [&](const helib::Ctxt& c) { helib::PtxtArray p(ctx); p.decrypt(c, sk); std::vector<double> v; p.store(v); return v[0]; };\n"
            << "    auto horner = [&](const helib::Ctxt& cx, const std::vector<double>& c) {\n"
            << "        if (c.size() == 1) return enc_all(c[0]);\n"
            << "        helib::Ctxt r = cx; if (std::abs(c[0] - 1.0) > 1e-12) r *= c[0];\n"
            << "        if (c[1] != 0.0) r += helib::PtxtArray(ctx, std::vector<double>(nslots, c[1]));\n"
            << "        for (size_t i = 2; i < c.size(); ++i) { r *= cx; if (c[i] != 0.0) r += helib::PtxtArray(ctx, std::vector<double>(nslots, c[i])); }\n"
            << "        return r;\n"
            << "    };\n"
            << "    const double x = " << format_double_literal(expr.x) << ", y = " << format_double_literal(expr.y) << ";\n"
            << "    const double native_expected = " << format_double_literal(native_exp) << ";\n"
            << "    const std::vector<double> coeffs = " << format_double_vec(expr.coeffs) << ";\n"
            << "    const std::vector<double> even_c = " << format_double_vec(fac.even_in_x2) << ";\n"
            << "    const std::vector<double> odd_c  = " << format_double_vec(fac.odd_in_x2) << ";\n"
            << "    helib::Ctxt ct_x = enc_slot(x, ROT), ct_y = enc_slot(y, ROT);\n"
            << "    helib::Ctxt ct_x_hor = ct_x, ct_y_hor = ct_y;\n"
            << "    if (ROT > 0) { helib::rotate(ct_x_hor, -ROT); helib::rotate(ct_y_hor, -ROT); }\n"
            << "    helib::Ctxt ct_hor = horner(ct_x_hor, coeffs);\n"
            << "    helib::Ctxt ct_std = enc_all(coeffs.back());\n"
            << "    if (coeffs.size() > 1) {\n"
            << "        helib::Ctxt xp = ct_x;\n"
            << "        for (int i = static_cast<int>(coeffs.size()) - 2; i >= 0; --i) {\n"
            << "            if (coeffs[i] != 0.0) { helib::Ctxt t = xp; if (std::abs(coeffs[i] - 1.0) > 1e-12) t *= coeffs[i]; ct_std += t; }\n"
            << "            if (i > 0) xp *= ct_x;\n"
            << "        }\n"
            << "    }\n"
            << "    helib::Ctxt ct_x2 = ct_x; ct_x2.square();\n"
            << "    helib::Ctxt ct_fac = horner(ct_x2, even_c);\n"
            << "    if (!odd_c.empty()) { helib::Ctxt od = horner(ct_x2, odd_c); od *= ct_x; ct_fac += od; }\n";
        if (expr.y_op == BivariateOp::AddY) {
            out << "    ct_hor += ct_y_hor; ct_std += ct_y; ct_fac += ct_y;\n";
        } else if (expr.y_op == BivariateOp::MulY) {
            out << "    ct_hor *= ct_y_hor; ct_std *= ct_y; ct_fac *= ct_y;\n";
        }
        out << "    if (ROT > 0) { helib::rotate(ct_std, -ROT); helib::rotate(ct_fac, -ROT); }\n"
            << "    double v_std = dec(ct_std), v_hor = dec(ct_hor), v_fac = dec(ct_fac);\n"
            << "    std::cout << \"Native=\" << native_expected << \" Standard=\" << v_std << \" Horner=\" << v_hor << \" Factored=\" << v_fac << std::endl;\n"
            << "    double tol = std::max(0.5, 1e-2 * std::abs(native_expected));\n"
            << "    return (std::abs(v_std - native_expected) <= tol && std::abs(v_hor - native_expected) <= tol && std::abs(v_fac - native_expected) <= tol) ? 0 : 1;\n}\n";
    }
    return path;
}

std::string generate_bool_mwe(
    const std::string& library,
    const std::string& mode,
    const BoolExpression& expr,
    const std::map<std::string, std::string>& results,
    const std::string& output_dir) {
    if (library != "OpenFHE") {
        return "";
    }
    const std::string path = next_mwe_path(resolve_output_dir(output_dir), library, mode);
    std::ofstream out(path);
    if (!out.is_open()) return "";

    int native_expected = -1;
    bool has_native = false;
    try {
        std::string native_expr = eidolon_expr::format_bool_expression(expr);
        std::string native_str = NativeExecutor().execute_logical_expression(native_expr);
        if (!native_str.empty()) {
            size_t pos = 0;
            int val = std::stoi(native_str, &pos);
            if (pos == native_str.size()) {
                native_expected = val;
                has_native = true;
            }
        }
    } catch (...) {
        has_native = false;
    }

    write_results_header(out, library, mode, results);
    out << "// Boolean expression: " << sanitize_cpp_comment(eidolon_expr::format_bool_expression(expr)) << "\n\n";
    out << "#include \"binfhecontext.h\"\n#include <cctype>\n#include <cstdint>\n#include <iostream>\n#include <stack>\n#include <string>\n\n"
        << "using namespace lbcrypto;\n\n"
        << "static int eval_tree(BinFHEContext& cc, LWEPrivateKey& sk, const std::string& tree, int form) {\n"
        << "    std::stack<std::string> sym; std::stack<LWECiphertext> op;\n"
        << "    for (size_t i = 0; i < tree.size(); ++i) {\n"
        << "        char c = tree[i];\n"
        << "        if (std::isspace(static_cast<unsigned char>(c)) || c == '(') continue;\n"
        << "        else if (c == '0' || c == '1') op.push(cc.Encrypt(sk, c - '0'));\n"
        << "        else if (tree.substr(i, 4) == \"NAND\") { sym.push(\"NAND\"); i += 3; }\n"
        << "        else if (tree.substr(i, 4) == \"XNOR\") { sym.push(\"XNOR\"); i += 3; }\n"
        << "        else if (tree.substr(i, 3) == \"AND\")  { sym.push(\"AND\");  i += 2; }\n"
        << "        else if (tree.substr(i, 3) == \"NOR\")  { sym.push(\"NOR\");  i += 2; }\n"
        << "        else if (tree.substr(i, 3) == \"XOR\")  { sym.push(\"XOR\");  i += 2; }\n"
        << "        else if (tree.substr(i, 3) == \"NOT\")  { sym.push(\"NOT\");  i += 2; }\n"
        << "        else if (tree.substr(i, 2) == \"OR\")   { sym.push(\"OR\");   i += 1; }\n"
        << "        else if (c == ')') {\n"
        << "            std::string g = sym.top(); sym.pop();\n"
        << "            if (g == \"NOT\") { auto a = op.top(); op.pop(); op.push(cc.EvalNOT(a)); continue; }\n"
        << "            auto b = op.top(); op.pop(); auto a = op.top(); op.pop();\n"
        << "            if (form == 1) {\n"
        << "                if (g == \"AND\") op.push(cc.EvalNOT(cc.EvalBinGate(NAND, a, b)));\n"
        << "                else if (g == \"OR\") op.push(cc.EvalNOT(cc.EvalBinGate(NOR, a, b)));\n"
        << "                else if (g == \"XOR\") op.push(cc.EvalBinGate(OR, cc.EvalBinGate(AND, a, cc.EvalNOT(b)), cc.EvalBinGate(AND, cc.EvalNOT(a), b)));\n"
        << "                else if (g == \"NAND\") op.push(cc.EvalBinGate(NAND, a, b));\n"
        << "                else if (g == \"NOR\") op.push(cc.EvalBinGate(NOR, a, b));\n"
        << "                else if (g == \"XNOR\") op.push(cc.EvalBinGate(XNOR, a, b));\n"
        << "            } else if (form == 2) {\n"
        << "                if (g == \"AND\") op.push(cc.EvalNOT(cc.EvalBinGate(OR, cc.EvalNOT(a), cc.EvalNOT(b))));\n"
        << "                else if (g == \"NAND\") op.push(cc.EvalNOT(cc.EvalBinGate(AND, a, b)));\n"
        << "                else if (g == \"NOR\") op.push(cc.EvalNOT(cc.EvalBinGate(OR, a, b)));\n"
        << "                else if (g == \"XNOR\") op.push(cc.EvalBinGate(OR, cc.EvalBinGate(AND, a, b), cc.EvalBinGate(AND, cc.EvalNOT(a), cc.EvalNOT(b))));\n"
        << "                else if (g == \"OR\") op.push(cc.EvalBinGate(OR, a, b));\n"
        << "                else if (g == \"XOR\") op.push(cc.EvalBinGate(XOR, a, b));\n"
        << "            } else {\n"
        << "                if (g == \"AND\") op.push(cc.EvalBinGate(AND, a, b));\n"
        << "                else if (g == \"OR\") op.push(cc.EvalBinGate(OR, a, b));\n"
        << "                else if (g == \"NAND\") op.push(cc.EvalBinGate(NAND, a, b));\n"
        << "                else if (g == \"NOR\") op.push(cc.EvalBinGate(NOR, a, b));\n"
        << "                else if (g == \"XOR\") op.push(cc.EvalBinGate(XOR, a, b));\n"
        << "                else if (g == \"XNOR\") op.push(cc.EvalBinGate(XNOR, a, b));\n"
        << "            }\n"
        << "        }\n"
        << "    }\n"
        << "    LWEPlaintext pt = 0; cc.Decrypt(sk, op.top(), &pt); return static_cast<int>(pt & 1);\n"
        << "}\n\n"
        << "int main() {\n"
        << "    BinFHEContext cc; cc.GenerateBinFHEContext(TOY, GINX);\n"
        << "    auto sk = cc.KeyGen(); cc.BTKeyGen(sk);\n"
        << "    const std::string tree = \"" << escape_cpp_string(expr.tree) << "\";\n"
        << "    int v_std = eval_tree(cc, sk, tree, 0);\n"
        << "    int v_hor = eval_tree(cc, sk, tree, 1);\n"
        << "    int v_fac = eval_tree(cc, sk, tree, 2);\n";
    if (has_native) {
        out << "    const int native_expected = " << native_expected << ";\n";
    }
    if (expr.post_op == BinFhePostOp::Sign) {
        out << "    BinFHEContext cc2; cc2.GenerateBinFHEContext(TOY, false, 17, 0, GINX, false);\n"
            << "    auto sk2 = cc2.KeyGen(); cc2.BTKeyGen(sk2);\n"
            << "    auto run_sign = [&](int b) {\n"
            << "        uint32_t m = ((" << static_cast<int>(expr.post_val) << "u & ~1u) | static_cast<uint32_t>(b)) % 256u;\n"
            << "        auto ct = cc2.EvalSign(cc2.Encrypt(sk2, m, FRESH, 256, 1u << 17));\n"
            << "        LWEPlaintext r = 0; cc2.Decrypt(sk2, ct, &r, 2); return static_cast<int>(r);\n"
            << "    };\n"
            << "    v_std = run_sign(v_std); v_hor = run_sign(v_hor); v_fac = run_sign(v_fac);\n";
    } else if (expr.post_op == BinFhePostOp::Floor) {
        out << "    BinFHEContext cc2; cc2.GenerateBinFHEContext(TOY, false);\n"
            << "    auto sk2 = cc2.KeyGen(); cc2.BTKeyGen(sk2);\n"
            << "    auto run_floor = [&](int b) {\n"
            << "        uint32_t m = ((" << static_cast<int>(expr.post_val) << "u & ~1u) | static_cast<uint32_t>(b)) % 8u;\n"
            << "        auto ct = cc2.EvalFloor(cc2.Encrypt(sk2, m, FRESH, 8), 1);\n"
            << "        LWEPlaintext r = 0; cc2.Decrypt(sk2, ct, &r, 4); return static_cast<int>(r);\n"
            << "    };\n"
            << "    v_std = run_floor(v_std); v_hor = run_floor(v_hor); v_fac = run_floor(v_fac);\n";
    } else if (expr.post_op == BinFhePostOp::Func) {
        out << "    BinFHEContext cc2; cc2.GenerateBinFHEContext(TOY, true, 12);\n"
            << "    auto sk2 = cc2.KeyGen(); cc2.BTKeyGen(sk2);\n"
            << "    auto fp = [](NativeInteger m, NativeInteger p1) -> NativeInteger { return (m < p1) ? (m * m * m) % p1 : ((m - p1 / 2) * (m - p1 / 2) * (m - p1 / 2)) % p1; };\n"
            << "    auto lut = cc2.GenerateLUTviaFunction(fp, 4);\n"
            << "    auto run_func = [&](int b) {\n"
            << "        uint32_t m = ((" << static_cast<int>(expr.post_val) << "u & ~1u) | static_cast<uint32_t>(b)) % 4u;\n"
            << "        auto ct = cc2.EvalFunc(cc2.Encrypt(sk2, m, FRESH, 4), lut);\n"
            << "        LWEPlaintext r = 0; cc2.Decrypt(sk2, ct, &r, 4); return static_cast<int>(r);\n"
            << "    };\n"
            << "    v_std = run_func(v_std); v_hor = run_func(v_hor); v_fac = run_func(v_fac);\n";
    } else if (expr.post_op == BinFhePostOp::Decomp) {
        out << "    BinFHEContext cc2; cc2.GenerateBinFHEContext(TOY, false, 17, 0, GINX, false);\n"
            << "    auto sk2 = cc2.KeyGen(); cc2.BTKeyGen(sk2);\n"
            << "    auto run_decomp = [&](int b) {\n"
            << "        const uint64_t base = cc2.GetMaxPlaintextSpace().ConvertToInt();\n"
            << "        const uint64_t P = base * 32ULL;\n"
            << "        uint64_t m = ((" << static_cast<int>(expr.post_val) << "ULL & ~1ULL) | static_cast<uint64_t>(b)) % P;\n"
            << "        auto digits = cc2.EvalDecomp(cc2.Encrypt(sk2, m, FRESH, P, 1u << 17));\n"
            << "        uint64_t rec = 0, mult = 1, cur_p = base;\n"
            << "        for (size_t i = 0; i < digits.size(); ++i) {\n"
            << "            if (i + 1 == digits.size()) { auto lp = GetMSB(P - 1) % GetMSB(base - 1); if (lp > 0) cur_p = 1ULL << lp; }\n"
            << "            LWEPlaintext d = 0; cc2.Decrypt(sk2, digits[i], &d, cur_p);\n"
            << "            rec += static_cast<uint64_t>(d) * mult; mult *= base;\n"
            << "        }\n"
            << "        return static_cast<int>(rec);\n"
            << "    };\n"
            << "    v_std = run_decomp(v_std); v_hor = run_decomp(v_hor); v_fac = run_decomp(v_fac);\n";
    }
    if (has_native) {
        out << "    std::cout << \"Native=\" << native_expected << \" Standard=\" << v_std << \" Horner=\" << v_hor << \" Factored=\" << v_fac << std::endl;\n"
            << "    return (v_std == native_expected && v_hor == native_expected && v_fac == native_expected) ? 0 : 1;\n}\n";
    } else {
        out << "    std::cout << \"Standard=\" << v_std << \" Horner=\" << v_hor << \" Factored=\" << v_fac << std::endl;\n"
            << "    return (v_std == v_hor && v_hor == v_fac) ? 0 : 1;\n}\n";
    }
    return path;
}

std::string generate_openfhe_ckks_boundary_mwe(
    uint32_t scale_mod_size,
    uint32_t ring_dim,
    double operand,
    double expected,
    double observed,
    const std::string& output_dir) {
    const std::string path = next_mwe_path(resolve_output_dir(output_dir), "OpenFHE", "CKKS_boundary");
    std::ofstream out(path);
    if (!out.is_open()) return "";

    out << std::setprecision(15);
    out << "// Auto-generated Eidolon MWE for OpenFHE CKKS boundary overflow (CVE-2024-50669)\n"
        << "// scaleModSize=" << scale_mod_size << ", ringDim=" << ring_dim
        << ", operand=" << operand << ", expected=" << expected << ", observed=" << observed << "\n\n"
        << "#include \"openfhe.h\"\n#include <cmath>\n#include <iostream>\n#include <limits>\n#include <vector>\n\n"
        << "using namespace lbcrypto;\n\n"
        << "int main() {\n"
        << "    CCParams<CryptoContextCKKSRNS> params;\n"
        << "    params.SetMultiplicativeDepth(1);\n"
        << "    params.SetScalingModSize(" << scale_mod_size << ");\n"
        << "    params.SetBatchSize(8);\n"
        << "    params.SetRingDim(" << ring_dim << ");\n"
        << "    params.SetSecurityLevel(HEStd_NotSet);\n"
        << "    auto cc = GenCryptoContext(params);\n"
        << "    cc->Enable(PKE); cc->Enable(KEYSWITCH); cc->Enable(LEVELEDSHE);\n"
        << "    auto kp = cc->KeyGen();\n"
        << "    auto ct = cc->Encrypt(kp.publicKey, cc->MakeCKKSPackedPlaintext(std::vector<double>{1.0, 2.0, 3.0, 4.0}));\n"
        << "    auto ct_out = cc->EvalMult(ct, " << format_double_literal(operand) << ");\n"
        << "    Plaintext dec; cc->Decrypt(kp.secretKey, ct_out, &dec); dec->SetLength(4);\n"
        << "    double got = dec->GetRealPackedValue()[0];\n"
        << "    std::cout << \"Expected=\" << " << format_double_literal(expected) << " << \" Got=\" << got << std::endl;\n"
        << "    return (std::abs(got - " << format_double_literal(expected) << ") <= 0.5) ? 0 : 1;\n}\n";
    return path;
}

}
