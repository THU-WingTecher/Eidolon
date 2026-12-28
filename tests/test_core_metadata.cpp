#include "baselines/common/fhe_ops.h"
#include "feedback.h"
#include "oracle.h"

#include <cassert>
#include <limits>

static_assert(OracleStatus::NoiseOverflow == OracleStatus::Inconclusive);
static_assert(static_cast<int>(OracleStatus::Valid) == 0);
static_assert(static_cast<int>(OracleStatus::Inconclusive) == 1);
static_assert(static_cast<int>(OracleStatus::CandidateMismatch) == 2);

int main() {
    auto& state = FeedbackContext::getInstance();
    state.setStatsFile("first.json");
    state.setRunMetadata("First", "mode A", "test", 0.02, 0.91);
    state.recordSupportedInput();
    state.recordValidInput();
    state.writeStatsIfConfigured();

    state.resetForTests();
    state.writeStatsIfConfigured();
    state.setStatsFile("second.json");
    state.setInitialNoiseBudget(std::numeric_limits<double>::infinity());
    state.setInitialNoiseBudget(std::numeric_limits<double>::quiet_NaN());
    state.writeStatsIfConfigured();

    state.setStatsFile("escaped.json");
    state.setRunMetadata("dummy\"\\", "line\nbreak", "tab\t", 0.1, 0.8);
    state.writeStatsIfConfigured();

    auto& base = BaselineStats::getInstance();
    base.resetForTests();
    base.configure("CL\"Fuzz\\", "SE\nAL", "BF\tV", "baseline_zero.json");
    base.flush();

    base.configure("CLFuzz", "SEAL", "BFV", "baseline_paired.json");
    base.recordSIC();
    base.recordVIC();
    base.maybeFlushPeriodically();

    base.resetForTests();
    base.flush();

    auto empty_bool = eidolon_oracle::evaluate_bool_oracle({{"Native", "1"}});
    assert(empty_bool.status == OracleStatus::Inconclusive);
    bool mismatched_native = eidolon_oracle::is_deterministic_real_mismatch(
        {{"Native", "1.0"}, {"Horner", "5.0"}},
        {{"Native", "2.0"}, {"Horner", "5.0"}},
        0.5);
    assert(!mismatched_native);
}
