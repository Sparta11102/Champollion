Champollion
Run ARM64 macOS apps on Intel Macs.

Champollion is a binary translator that aims to do what Rosetta 2 does -- in reverse. Where Rosetta 2
brings Intel apps to Apple silicon, Champollion is being built to bring ARM64 apps back to the Intel
Macs Apple left behind. A whole arm64 Mach-O executable is mapped at its own slid addresses, its
chained-fixup rebases and binds are applied, its code is translated and executed natively, and calls
into the host's own libraries go through an ABI bridge.

## Status at a glance

| Track | State | Where |
|---|---|---|
| ARM64 decoder | **Done** for the integer base ISA, scalar FP, pointer authentication and the LSE/`cas` atomics; 100.00% of the instruction words in a shipping Rosetta runtime decode and translate | `src/arm64_decoder.cpp` |
| AOT backend | **Done** for the same integer ISA and scalar FP, plus vector loads/stores and a subset of vector arithmetic; emits assembly text | `proto/aot_translator.py` |
| C++ JIT | **Done** for the same integer and scalar-FP surface; guest registers live in host registers across a region, so the measured 100M-iteration loop runs at **1.00x** native | `src/x64_backend.cpp` |
| LLVM backend | **Prototype**: the integer ISA plus `ccmp`/`ccmn`, **14.6x** faster than the hand-emitted AOT output on a measured loop; no memory access, calls or SIMD yet | `proto/llvm_backend.py` |
| Mach-O loader | **Done**: segments at their slid VM addresses, `__bss` zero-filled, chained fixups (rebases and binds) applied, `svc #0x80` lowered to an x86-64 `syscall` | `src/macho_loader.cpp`, `src/macho_fixups.cpp`, `src/macho_bind.cpp` |
| ABI bridge (API-overlay phase 4) | **Working**: scalar, stack and mixed arguments, 16-byte struct returns, variadic `al`, real `puts`/`printf`/`ldexp`/`fmod`/`strtod`/`snprintf`; reverse thunks, structs over 16 bytes, HFAs, `va_list` and Objective-C are not written | `src/bridge.cpp` |
| Analyzer and verdict | **Done**: imports, exports, ObjC classes/selectors, SDK and deployment target, shim manifests, four verdicts; 39 checks against three real arm64 apps | `analyzer/`, `champollion_analyze.py` |
| Shim manifests | **Format and loader done**; every entry is still marked `planned`, because no shim library exists yet | `manifests/` |
| IPA installer | **Inspection only**: it reads an IPA, analyzes it and tries to translate it, and says plainly when it cannot. Nothing is installed yet | `beta/ipa-installer/` |
| Wine, AVX | Self-checking experiments kept out of the translator's path | `beta/wine/`, `beta/avx/` |

## What runs today

`python3 run_tests.py` runs **24 suites, all passing**, and they execute code rather than inspect it:
the translated x86-64 is compared register by register and byte by byte against an independent ARM64
reference model, and whole arm64 Mach-O executables built by Apple's clang are loaded, fixed up and
run.

* **Whole programs.** `tests/loader_run.py` builds two real arm64 executables and runs them: one
  writes through `svc #0x80` and exits, the other runs a 100M-iteration loop. `tests/fixups_run.py`
  runs a third whose own pointer table and imported symbol both have to be fixed up before it can
  print anything. The translated loop runs at 1.00x the native x86-64 build -- 24.4x to 3.6x came
  from flag liveness, 3.6x to 1.00x from keeping guest registers resident in host registers.
* **Instruction coverage.** 1745 directed cases plus hundreds of random programs per backend, all
  executed and compared: every bitfield `immr`/`imms`, every logical immediate, add/sub immediate with
  every SP/Rn/Rd combination, all 16 condition codes, widening and high multiplies, divide by zero
  and `INT_MIN / -1`, `rbit`/`rev`/`clz`/`cls`, carry chains, the LSE atomics and `cas`, and 1024
  `ccmp`/`ccmn` cases in the LLVM backend.
* **The ABI bridge.** `tests/bridge_run.py` builds eleven arm64 guests and has them call host
  functions: integer, mixed and stack arguments, a callee that clobbers every caller-saved register,
  eight integers plus eight doubles, `puts` through both `blr` and the `br` tail-call path,
  `printf("%d %.2f %s")`, `snprintf`, `ldexp`, `fmod`, `strtod`, 16-byte struct returns in `x0:x1`
  and `d0:d1`, and a stack-alignment probe that proves the host entry sees `rsp % 16 == 8`.
* **The analyzer.** `tests/analyzer_test.py` builds three arm64 apps with clang and checks 39 facts:
  the import set against `dyld_info -imports`, weak imports, ObjC classes, selector references, the
  host export database, and that a required missing symbol refuses while the same symbol covered by
  a manifest shim turns the verdict back into "should work".

## The API-overlay track

The goal is to run apps built against a newer macOS on this one by interposing dyld's lookup path,
rather than patching each app. Seven phases:

| Phase | State |
|---|---|
| 1. Analyzer: read the app's real Mach-O tables | **Done** |
| 2. Shim manifest format and matching | **Done** |
| 3. Apply an image's chained fixups at load time | **Done** (rebases and binds) |
| 4. ABI bridge: call bound host functions | **In progress** -- forward calls work end to end |
| 5. Shim libraries that provide the missing symbols | Not started |
| 6. dyld-style dylib resolution and the override order | Not started |
| 7. Objective-C and UIKit | Not started |

Ask it what a binary needs before anything is installed:

```
$ python3 champollion_analyze.py /tmp/an/app
arm64, macos 14.0 (sdk 27.2), fixups 64-offset
4 dylibs, 11 imports, 4 classes, 6 selectors (1 local), 17 rebases, 15 binds
host: macOS 12.7.6 shims: 0 implemented, 4 planned

verdict: won't work
- deployment target macOS 14.0 is newer than this Mac's macOS 12.7.6
```

It answers *runs natively / should work / partial / won't work* from three sources that do not
guess: the app's own Mach-O tables, this Mac's exports and live Objective-C runtime (cached in
SQLite under `~/Library/Caches/Champollion`), and the shim manifests in `manifests/`. `--json`
prints the full report.

## What does not work yet

Nothing here is hidden behind a warning that never fires; each of these refuses with a reason rather
than approximating:

* **Vector SIMD operations.** The vector register file and its loads/stores translate in both
  backends, but `dup`, `movi`, the vector logical and compare forms, `ext`, element-wise arithmetic,
  reductions, lane moves and narrowing/widening refuse. Real binaries use these constantly, so this
  is the largest single gap.
* **dylib resolution and the resolution order.** A bind is answered by one provider callback, not by
  loading a `.dylib` and asking it, so there is no `dyld`, no libSystem and no override shim order yet.
* **Reverse thunks.** Host code cannot call back into guest code, which is what `qsort` with a guest
  comparator, `pthread_create` and every framework callback need. Structs over 16 bytes (the hidden
  `sret` pointer), HFAs and `va_list` arguments are also still missing.
* **Objective-C and Swift.** Class lists and selectors are read by the analyzer, but `objc_msgSend`
  has no thunk and Swift metadata is not interpreted.
* **Classic `LC_DYLD_INFO` binds.** Images that carry the old bind opcodes are refused rather than run
  with empty slots.
* **The installer.** It inspects and attempts translation, and never reports an app as installed
  unless it is runnable. None are yet.

## Tests

```
python3 run_tests.py                                   # all 24 suites
BENCH_ITERS=2000000 python3 proto/bench_backends.py   # hand AOT vs LLVM
python3 beta/run_beta_tests.py                        # the experimental tracks
```

The suites need macOS on an Intel Mac and Apple's command-line tools (clang, `otool`, `dyld_info`);
the LLVM differential additionally needs `pip install llvmlite` and skips cleanly without it.

What the tests do **not** prove: behaviour on real ARM64 hardware (the reference model was written
from the ARM Architecture Reference Manual, not validated against a device or QEMU), anything beyond
the covered instruction set, and any real application -- no app from the App Store has been run.

## Layout

```
src/ + proto/           the translator: C++ JIT, AOT assembly backend, ARM64 decoder, LLVM prototype, tests
analyzer/ + manifests/  the API-overlay analyzer: Mach-O report, host export database, shim manifests, verdict
beta/                   experimental or in-progress tracks, out of the translator's path (see beta/README.md)
macos-installer-native/ the native installer app
```

## Requirements

macOS 11 (Big Sur) or later on an Intel Mac, and Python 3.8+ (included with the Xcode Command Line
Tools) plus `clang` for the tests that build arm64 guests.

## Next, in order

1. Reverse thunks, so the host can call back into guest code (the `qsort` comparator, `pthread_create`,
   framework callbacks).
2. Structs over 16 bytes and HFAs (the `sret` pointer), then `va_list` forwarding.
3. Vector SIMD operations -- the hard prerequisite for any real binary.
4. Generate the signature table with libclang from the SDK headers instead of writing it by hand.
5. dyld-style dylib resolution and the override-shim order, then a first shim library.
6. Make the LLVM backend the shipping one (link LLVM from CMake, lift `x64_backend.cpp` the way
   `proto/llvm_backend.py` does); it is already 14.6x faster on the measured loop.
7. Objective-C and UIKit, then the installer that can actually bring an app up.

