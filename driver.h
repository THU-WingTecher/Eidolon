#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

class NativeExecutor;
class FheExecutor;

class Driver {
public:
    Driver();
    ~Driver();

    void initialize(const std::string& library_name, const std::string& test_mode);
    void run(const uint8_t* data, std::size_t size);

    std::optional<int64_t> get_plaintext_modulus_from_executor() const;

private:
    void run_integer_test(const uint8_t* data, std::size_t size);
    void run_real_test(const uint8_t* data, std::size_t size);
    void run_boolean_logic_test(const uint8_t* data, std::size_t size);

    std::unique_ptr<NativeExecutor> native_executor;
    std::unique_ptr<FheExecutor> fhe_executor;

    std::string current_mode;
    std::string current_library;

    bool is_initialized = false;
};
