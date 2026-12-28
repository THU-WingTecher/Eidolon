# Baseline Fuzzer Harnesses for FHE Libraries

Local FHE fuzzing harnesses adapting the four baseline tools evaluated in the [paper](https://doi.org/10.1145/3808109).

| Baseline | Upstream Reference | Harness Binary | Core Mechanism (Paper Sections 3 & 6) |
| --- | --- | --- | --- |
| **CLFuzz** | [THU-WingTecher/CLFuzz](https://github.com/THU-WingTecher/CLFuzz) (TOSEM '23) | `build/BaselineCLFuzz` | Semantic-aware API signature & modulus-bound mutator over structured FHE API call sequences; no expression tree construction, no noise feedback, no equivalence oracle. |
| **Cryptofuzz** | [MozillaSecurity/cryptofuzz](https://github.com/MozillaSecurity/cryptofuzz) | `build/BaselineCryptofuzz` | `Datasource`-style byte-stream deserialization + default coverage-guided LibFuzzer mutation + single-op algebraic differential checking; no FHE semantics or noise awareness. |
| **CDF** | [kudelskisecurity/cdf](https://github.com/kudelskisecurity/cdf) (Black Hat '17) | `build/BaselineCDF` | Unconstrained differential cryptographic API fuzzing with random parameter/chain generation; lacks noise management and coverage-guided expression evolution. |
| **Peach** | [MozillaSecurity/peach](https://github.com/MozillaSecurity/peach) | `build/BaselinePeach` | Grammar-based generation/mutation parsed from the Peach Pit XML specification (`peach/fhe_grammar.xml`); produces syntactically valid FHE inputs without noise-budget feedback. |

## Building & Running

All baseline binaries are built automatically alongside `Eidolon` via the CMake build.

Run any baseline directly with the same environment interface as Eidolon:

```bash
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/BaselineCLFuzz seeds/integer/ -max_total_time=30
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/BaselineCryptofuzz seeds/integer/ -max_total_time=30
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/BaselineCDF seeds/integer/ -max_total_time=30
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/BaselinePeach seeds/integer/ -max_total_time=30
```

Each baseline harness uses the same `FUZZ_LIB` / `FUZZ_MODE` environment selection as Eidolon.
