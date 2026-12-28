#pragma once

#include "expression.h"
#include <cstdint>
#include <map>
#include <string>

namespace eidolon_mwe {

std::string generate_int_mwe(
    const std::string& library,
    const std::string& mode,
    const IntExpression& expr,
    int64_t plaintext_modulus,
    const std::map<std::string, std::string>& results,
    const std::string& output_dir = "");

std::string generate_real_mwe(
    const std::string& library,
    const std::string& mode,
    const RealExpression& expr,
    const std::map<std::string, std::string>& results,
    const std::string& output_dir = "");

std::string generate_bool_mwe(
    const std::string& library,
    const std::string& mode,
    const BoolExpression& expr,
    const std::map<std::string, std::string>& results,
    const std::string& output_dir = "");

std::string generate_openfhe_ckks_boundary_mwe(
    uint32_t scale_mod_size,
    uint32_t ring_dim,
    double operand,
    double expected,
    double observed,
    const std::string& output_dir = "");

}
