#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace eidolon_api_fuzz {

bool is_enabled();

bool supports(const std::string& library, const std::string& mode);

void run_api_fuzz(const std::string& library, const std::string& mode,
                  const uint8_t* data, size_t size);

}
