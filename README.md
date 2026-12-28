<div align="center">

# Eidolon

**Perform Noise-Aware Fuzzing on FHE Libraries via Equivalence Expression Transformation**

**FSE 2026** &mdash; Proceedings of the ACM on Software Engineering, Volume 3, Issue FSE

[![Code License](https://img.shields.io/badge/Code_License-MIT-green?style=for-the-badge)](LICENSE)
[![Data License](https://img.shields.io/badge/Data_License-CC_BY_4.0-blue?style=for-the-badge)](DATA_LICENSE)

</div>

<p align="center">
  <img src="docs/assets/eidolon_workflow.png" width="100%" alt="Eidolon workflow"/>
</p>

## 📖 Overview

Eidolon is a noise-aware fuzzer for fully homomorphic encryption (FHE) libraries. It checks whether equivalent expressions give the same result after decryption.

For `x = 3`, both `(x+1)²` and `x²+2x+1` should give **16**, just as they do in plaintext.

### Supported Libraries

| Library | Version | Schemes |
| --- | --- | --- |
| **OpenFHE** | `1.2.1` | BFV, BGV, CKKS, TFHE (BinFHE) |
| **Microsoft SEAL** | `4.1.2` | BFV, BGV, CKKS |
| **HElib** | `2.3.0` | BGV, CKKS |
| **TFHE** | `1.0.1` | TFHE |

## 📁 Repository Structure

```text
Eidolon/
├── baselines/                  # Baseline FHE fuzzer harnesses (CLFuzz, Cryptofuzz, CDF, Peach)
├── bug_reports/                # Bug reports, metadata, and standalone PoCs
├── data/                       # Paper reference tables
├── docs/                       # Workflow figure
├── libraries/                  # OpenFHE, SEAL, HElib, and TFHE adapters
├── seeds/                      # Integer, real, and boolean seed corpora
├── tests/                      # C++ unit and integration tests
├── third_party/                # Instrumented FHE library dependencies (local build)
├── CMakeLists.txt
├── CITATION.cff
├── LICENSE
└── DATA_LICENSE
```

## 🚀 Build

Eidolon uses CMake and requires the instrumented FHE library dependencies under `third_party/install/` (OpenFHE `1.2.1`, Microsoft SEAL `4.1.2`, HElib `2.3.0`, and TFHE `1.0.1`).

```bash
cmake -S . -B build -DCMAKE_CXX_COMPILER=clang++
cmake --build build -j
```

This produces `build/Eidolon`, `build/EidolonTests`, and the four baseline harnesses (`build/BaselineCLFuzz`, `build/BaselineCryptofuzz`, `build/BaselineCDF`, `build/BaselinePeach`).

## 🏃 Usage

Set `FUZZ_LIB` and `FUZZ_MODE`, then pass the matching seed directory to `./build/Eidolon`:

```bash
# Microsoft SEAL (BFV)
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/Eidolon seeds/integer/

# OpenFHE (CKKS)
FUZZ_LIB=OpenFHE FUZZ_MODE=CKKS ./build/Eidolon seeds/real/

# HElib (BGV)
FUZZ_LIB=HELib FUZZ_MODE=BGV ./build/Eidolon seeds/integer/

# OpenFHE BinFHE (boolean logic)
FUZZ_LIB=OpenFHE FUZZ_MODE=TFHE ./build/Eidolon seeds/boolean/

# TFHE v1.0.1
FUZZ_LIB=TFHE FUZZ_MODE=TFHE ./build/Eidolon seeds/integer/
```

Candidate inconsistencies are written to `crashes_<library>_<mode>.log` and standalone C++ reproducers (`mwe_<library>_<mode>_<id>.cpp`).

## 🐛 Bug Reports

The 20 bug reports, CVE identifiers, and standalone PoCs are documented in [`bug_reports/README.md`](bug_reports/README.md).

## 📄 Citation

```bibtex
@article{xian2026eidolon,
  author  = {Xian, Zhensheng and Yan, Zhen and Chen, Yuanliang and Cao, Xuelian and Ma, Fuchen and Shi, Dalong and Jiang, Yu},
  title   = {Eidolon: Perform Noise-Aware Fuzzing on FHE Libraries via Equivalence Expression Transformation},
  journal = {Proceedings of the ACM on Software Engineering},
  volume  = {3},
  number  = {FSE},
  articleno = {FSE102},
  pages   = {1--22},
  year    = {2026},
  month   = jul,
  doi     = {10.1145/3808109}
}
```

## ⚖️ License

- Code in this repository is released under the MIT License (see [`LICENSE`](LICENSE)).
- Data and artifact metadata are released under the Creative Commons Attribution 4.0 International License (see [`DATA_LICENSE`](DATA_LICENSE)).
