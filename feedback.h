#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <list>
#include <locale>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

enum class NoiseRegion {
    Unknown,
    Overflow,
    Low,
    Mid,
    High
};

struct SeedNoiseEntry {
    double min_noise = -1.0;
    NoiseRegion region = NoiseRegion::Unknown;
    bool valid = false;
    uint32_t visits = 0;
};

class FeedbackContext {
public:
    static FeedbackContext& getInstance() {
        static FeedbackContext instance;
        return instance;
    }

    FeedbackContext(const FeedbackContext&) = delete;
    void operator=(const FeedbackContext&) = delete;

    void resetForTests() {
        std::lock_guard<std::mutex> lock(mtx);
        initial_noise.reset();
        last_known_noise.reset();
        case_min_noise.reset();
        last_run_was_successful.reset();
        last_region = NoiseRegion::Unknown;
        in_test_case = false;
        boundary_seeds.clear();
        boundary_cursor = 0;
        seed_noise_table.clear();
        seed_lru_order.clear();
        sic_count.store(0);
        vic_count.store(0);
        sic_limit.store(0);
        raw_mismatches.store(0);
        confirmed_bugs.store(0);
        overflow_region_count.store(0);
        low_region_count.store(0);
        mid_region_count.store(0);
        high_region_count.store(0);
        shallow_deprioritized_count.store(0);
        library_name.clear();
        test_mode.clear();
        mutator_name = "noise_aware";
        stats_file_path.clear();
        has_flushed_stats = false;
        last_stats_flush = {};
        tau_low_ratio = 0.10;
        tau_high_ratio = 0.80;
    }

    static uint64_t hashSeed(const uint8_t* data, size_t size) {
        uint64_t h = 14695981039346656037ULL;
        for (size_t i = 0; i < size; ++i) {
            h ^= static_cast<uint64_t>(data[i]);
            h *= 1099511628211ULL;
        }
        return h;
    }

    void setInitialNoiseBudget(double noise) {
        std::lock_guard<std::mutex> lock(mtx);
        if (std::isfinite(noise) && noise > 0.0) {
            initial_noise = noise;
        }
    }

    std::optional<double> getInitialNoiseBudget() {
        std::lock_guard<std::mutex> lock(mtx);
        return initial_noise;
    }

    void beginTestCase() {
        std::lock_guard<std::mutex> lock(mtx);
        in_test_case = true;
        case_min_noise.reset();
    }

    void updateNoiseBudget(double noise) {
        if (!std::isfinite(noise)) {
            noise = 0.0;
        }
        std::lock_guard<std::mutex> lock(mtx);
        if (!initial_noise.has_value() && noise > 0.0) {
            initial_noise = noise;
        }
        if (in_test_case) {
            if (!case_min_noise.has_value() || noise < *case_min_noise) {
                case_min_noise = noise;
            }
        }
        last_known_noise = in_test_case ? case_min_noise : std::optional<double>(noise);
    }

    std::optional<double> getCurrentCaseMinNoise() {
        std::lock_guard<std::mutex> lock(mtx);
        return case_min_noise;
    }

    NoiseRegion endTestCase(bool valid, const uint8_t* seed_data = nullptr, size_t seed_size = 0) {
        std::lock_guard<std::mutex> lock(mtx);
        in_test_case = false;
        last_run_was_successful = valid;
        if (case_min_noise.has_value()) {
            last_known_noise = case_min_noise;
        }
        NoiseRegion region = classifyLocked(valid);
        last_region = region;
        if (seed_data && seed_size > 0) {
            constexpr size_t MAX_SEED_ENTRIES = 4096;
            uint64_t key = hashSeed(seed_data, seed_size);
            auto it = seed_noise_table.find(key);
            if (it != seed_noise_table.end()) {
                seed_lru_order.splice(seed_lru_order.begin(), seed_lru_order, it->second.second);
                auto& entry = it->second.first;
                entry.min_noise = case_min_noise.value_or(last_known_noise.value_or(-1.0));
                entry.region = region;
                entry.valid = valid;
                ++entry.visits;
            } else {
                while (seed_noise_table.size() >= MAX_SEED_ENTRIES && !seed_lru_order.empty()) {
                    uint64_t victim = seed_lru_order.back();
                    seed_lru_order.pop_back();
                    seed_noise_table.erase(victim);
                }
                seed_lru_order.push_front(key);
                SeedNoiseEntry entry;
                entry.min_noise = case_min_noise.value_or(last_known_noise.value_or(-1.0));
                entry.region = region;
                entry.valid = valid;
                entry.visits = 1;
                seed_noise_table.emplace(key, std::make_pair(entry, seed_lru_order.begin()));
            }
        }
        switch (region) {
            case NoiseRegion::Overflow: overflow_region_count.fetch_add(1); break;
            case NoiseRegion::Low:      low_region_count.fetch_add(1);      break;
            case NoiseRegion::Mid:      mid_region_count.fetch_add(1);      break;
            case NoiseRegion::High:     high_region_count.fetch_add(1);     break;
            case NoiseRegion::Unknown:  break;
        }
        maybeFlushStatsLocked();
        return region;
    }

    std::optional<SeedNoiseEntry> lookupSeedNoise(const uint8_t* seed_data, size_t seed_size) {
        if (!seed_data || seed_size == 0) return std::nullopt;
        std::lock_guard<std::mutex> lock(mtx);
        auto it = seed_noise_table.find(hashSeed(seed_data, seed_size));
        if (it == seed_noise_table.end()) return std::nullopt;
        seed_lru_order.splice(seed_lru_order.begin(), seed_lru_order, it->second.second);
        return it->second.first;
    }

    size_t seedTableSize() {
        std::lock_guard<std::mutex> lock(mtx);
        return seed_noise_table.size();
    }

    void recordShallowDeprioritized() { shallow_deprioritized_count.fetch_add(1); }
    uint64_t getShallowDeprioritizedCount() const { return shallow_deprioritized_count.load(); }

    std::optional<double> getNoiseBudget() {
        std::lock_guard<std::mutex> lock(mtx);
        return last_known_noise;
    }

    NoiseRegion getLastRegion() {
        std::lock_guard<std::mutex> lock(mtx);
        return last_region;
    }

    void setLastRunSuccess(bool success) {
        std::lock_guard<std::mutex> lock(mtx);
        last_run_was_successful = success;
        last_region = classifyLocked(success);
    }

    std::optional<bool> getLastRunSuccess() {
        std::lock_guard<std::mutex> lock(mtx);
        return last_run_was_successful;
    }

    void recordBoundarySeed(const uint8_t* data, size_t size) {
        if (!data || size == 0 || size > 1024) return;
        std::lock_guard<std::mutex> lock(mtx);
        constexpr size_t MAX_BOUNDARY_SEEDS = 64;
        std::vector<uint8_t> copy(data, data + size);
        if (boundary_seeds.size() < MAX_BOUNDARY_SEEDS) {
            boundary_seeds.push_back(std::move(copy));
        } else {
            boundary_seeds[boundary_cursor % MAX_BOUNDARY_SEEDS] = std::move(copy);
            ++boundary_cursor;
        }
    }

    size_t boundarySeedCount() {
        std::lock_guard<std::mutex> lock(mtx);
        return boundary_seeds.size();
    }

    size_t sampleBoundarySeed(std::mt19937& rng, uint8_t* out, size_t maxSize) {
        std::lock_guard<std::mutex> lock(mtx);
        if (boundary_seeds.empty() || !out) return 0;
        std::uniform_int_distribution<size_t> dist(0, boundary_seeds.size() - 1);
        const auto& chosen = boundary_seeds[dist(rng)];
        if (chosen.size() > maxSize) return 0;
        std::memcpy(out, chosen.data(), chosen.size());
        return chosen.size();
    }

    void setRunMetadata(const std::string& lib, const std::string& mode,
                        const std::string& mutator, double tau_low, double tau_high) {
        std::lock_guard<std::mutex> lock(mtx);
        library_name = lib;
        test_mode = mode;
        mutator_name = mutator;
        if (!std::isfinite(tau_low)) tau_low = 0.10;
        if (!std::isfinite(tau_high)) tau_high = 0.80;
        tau_low = std::clamp(tau_low, 0.0, 1.0);
        tau_high = std::clamp(tau_high, 0.0, 1.0);
        if (tau_low >= tau_high) {
            tau_low = 0.10;
            tau_high = 0.80;
        }
        tau_low_ratio = tau_low;
        tau_high_ratio = tau_high;
    }

    void setSICLimit(uint64_t limit) { sic_limit.store(limit); }
    uint64_t getSICLimit() const { return sic_limit.load(); }

    void setStatsFile(const std::string& path) {
        std::lock_guard<std::mutex> lock(mtx);
        stats_file_path = path;
    }

    uint64_t recordSupportedInput() { return sic_count.fetch_add(1) + 1; }
    uint64_t recordValidInput() { return vic_count.fetch_add(1) + 1; }
    void recordRawMismatch() { raw_mismatches.fetch_add(1); }
    void recordConfirmedBug() { confirmed_bugs.fetch_add(1); }

    uint64_t getSIC() const { return sic_count.load(); }
    uint64_t getVIC() const { return vic_count.load(); }
    uint64_t getRawMismatches() const { return raw_mismatches.load(); }
    uint64_t getConfirmedBugs() const { return confirmed_bugs.load(); }

    uint64_t getOverflowRegionCount() const { return overflow_region_count.load(); }
    uint64_t getLowRegionCount() const { return low_region_count.load(); }
    uint64_t getMidRegionCount() const { return mid_region_count.load(); }
    uint64_t getHighRegionCount() const { return high_region_count.load(); }

    bool isSICLimitReached() const {
        uint64_t lim = sic_limit.load();
        return lim > 0 && sic_count.load() >= lim;
    }

    void maybeFlushStats() {
        std::lock_guard<std::mutex> lock(mtx);
        maybeFlushStatsLocked();
    }

    void writeStatsIfConfigured() {
        std::lock_guard<std::mutex> lock(mtx);
        writeStatsLocked();
    }

private:
    FeedbackContext() = default;

    void maybeFlushStatsLocked() {
        if (stats_file_path.empty()) return;
        auto now = std::chrono::steady_clock::now();
        if (has_flushed_stats &&
            std::chrono::duration_cast<std::chrono::seconds>(now - last_stats_flush).count() < 2) {
            return;
        }
        last_stats_flush = now;
        has_flushed_stats = true;
        writeStatsLocked();
    }

    static std::string jsonString(const std::string& text) {
        static constexpr char hex[] = "0123456789abcdef";
        std::string result(1, '"');
        for (unsigned char ch : text) {
            if (ch < 0x20) {
                result += "\\u00";
                result += hex[ch >> 4];
                result += hex[ch & 15];
            } else {
                if (ch == '"' || ch == '\\') result += '\\';
                result += static_cast<char>(ch);
            }
        }
        return result + '"';
    }

    void writeStatsLocked() const {
        if (stats_file_path.empty()) return;
        const std::string tmp_path = stats_file_path + ".tmp";
        std::ofstream out(tmp_path);
        if (!out.is_open()) return;
        out.imbue(std::locale::classic());
        const uint64_t sic = sic_count.load();
        const uint64_t vic = vic_count.load();
        out << "{\n"
            << "  \"library\": " << jsonString(library_name) << ",\n"
            << "  \"mode\": " << jsonString(test_mode) << ",\n"
            << "  \"mutator\": " << jsonString(mutator_name) << ",\n"
            << "  \"tau_low_ratio\": " << std::fixed << std::setprecision(4) << tau_low_ratio << ",\n"
            << "  \"tau_high_ratio\": " << std::fixed << std::setprecision(4) << tau_high_ratio << ",\n"
            << "  \"initial_noise_budget\": " << std::fixed << std::setprecision(2) << initial_noise.value_or(-1.0) << ",\n"
            << "  \"last_noise_budget\": " << std::fixed << std::setprecision(2) << last_known_noise.value_or(-1.0) << ",\n"
            << "  \"sic\": " << sic << ",\n"
            << "  \"vic\": " << vic << ",\n"
            << "  \"valid_ratio_pct\": ";
        if (sic == 0) {
            out << "null";
        } else {
            out << std::fixed << std::setprecision(2) << (100.0 * vic / sic);
        }
        out << ",\n"
            << "  \"raw_mismatches\": " << raw_mismatches.load() << ",\n"
            << "  \"confirmed_bugs\": " << confirmed_bugs.load() << ",\n"
            << "  \"noise_regions\": {\n"
            << "    \"overflow\": " << overflow_region_count.load() << ",\n"
            << "    \"low\": " << low_region_count.load() << ",\n"
            << "    \"mid\": " << mid_region_count.load() << ",\n"
            << "    \"high\": " << high_region_count.load() << "\n"
            << "  }\n"
            << "}\n";
        out.close();
        if (!out || std::rename(tmp_path.c_str(), stats_file_path.c_str()) != 0) {
            std::remove(tmp_path.c_str());
        }
    }

    NoiseRegion classifyLocked(bool valid) const {
        if (!valid) {
            return NoiseRegion::Overflow;
        }
        if (!last_known_noise.has_value()) {
            return NoiseRegion::Unknown;
        }
        double eta = *last_known_noise;
        if (eta <= 0.0) {
            return NoiseRegion::Overflow;
        }
        double eta0 = initial_noise.value_or(100.0);
        if (eta0 <= 0.0) eta0 = 100.0;
        double tau_low = tau_low_ratio * eta0;
        double tau_high = tau_high_ratio * eta0;
        if (eta < tau_low) return NoiseRegion::Low;
        if (eta >= tau_high) return NoiseRegion::High;
        return NoiseRegion::Mid;
    }

    std::mutex mtx;
    std::optional<double> initial_noise;
    std::optional<double> last_known_noise;
    std::optional<double> case_min_noise;
    std::optional<bool> last_run_was_successful;
    NoiseRegion last_region = NoiseRegion::Unknown;
    bool in_test_case = false;

    std::vector<std::vector<uint8_t>> boundary_seeds;
    size_t boundary_cursor = 0;
    std::list<uint64_t> seed_lru_order;
    std::unordered_map<uint64_t, std::pair<SeedNoiseEntry, std::list<uint64_t>::iterator>> seed_noise_table;

    std::atomic<uint64_t> sic_count{0};
    std::atomic<uint64_t> vic_count{0};
    std::atomic<uint64_t> sic_limit{0};
    std::atomic<uint64_t> raw_mismatches{0};
    std::atomic<uint64_t> confirmed_bugs{0};

    std::atomic<uint64_t> overflow_region_count{0};
    std::atomic<uint64_t> low_region_count{0};
    std::atomic<uint64_t> mid_region_count{0};
    std::atomic<uint64_t> high_region_count{0};
    std::atomic<uint64_t> shallow_deprioritized_count{0};

    std::string library_name;
    std::string test_mode;
    std::string mutator_name = "noise_aware";
    double tau_low_ratio = 0.10;
    double tau_high_ratio = 0.80;
    std::string stats_file_path;
    bool has_flushed_stats = false;
    std::chrono::steady_clock::time_point last_stats_flush{};
};
