Champollion
Run ARM64 macOS apps on Intel Macs.

Champollion is an binary translator that aims to do what Rosetta 2 does — in reverse. Where Rosetta 2 brings Intel apps to Apple silicon, Champollion is being built to bring ARM64 apps back to the Intel Macs Apple left behind.

Requirements Macos 11+

Upcoming and in testing
Ipa app installer and launcher

Real app support, one instruction at a time

A whole arm64 Mach-O executable now runs end to end on the Intel side: the loader maps its segments
at their own slid addresses, the JIT translates the entry point, and `svc #0x80` becomes a Darwin
system call. `tests/loader_run.py` builds two real arm64 binaries with Apple's clang and runs them —
one `write`/`exit` program, and a 100M-iteration loop that now runs at native speed: guest registers
are held in host registers across the loop instead of in a context array (24.4x → 3.6x from flag
liveness, 3.6x → 1.00x from residency). The loader also applies each image's chained-fixup rebases
and binds, so a program whose pointer table points into its own text runs; a required import that
nobody provides refuses the load and names the symbol, and a weak one becomes null. Anything that
needs dyld, a dylib, or vector SIMD still refuses with a reason instead of guessing — and
loads/stores still leave the fast path, so real code with memory traffic is slower than that loop.

Can this Mac run this app?

`python3 champollion_analyze.py Some.app` answers that before anything is installed. It reads the
app's real Mach-O tables (chained-fixup imports, the export trie, Objective-C classes and selectors),
compares them with this Mac's own exports and live Objective-C runtime, and checks the shim manifests
in `manifests/`. The answer is one of runs natively / should work / partial / won't work, with the
exact symbols, classes or selectors in the way — for example a deployment target newer than this
macOS, or a symbol no library here exports and no shim covers. Add `--json` for the full report.
Phases 1-3 work and are tested: the analyzer, the shim manifest format, and applying an image's
chained fixups (rebases and binds) at load time. Phase 4 -- the ABI bridge that lets translated
arm64 code actually call a bound host function -- is working for scalar and stack arguments and
for 16-byte struct returns; reverse thunks (host code calling back into guest code), structs
larger than 16 bytes and Objective-C method calls are still to come, and no shim library exists yet.
Layout
src/ + proto/ — the translator: the C++ JIT, the AOT assembly backend, the ARM64 decoder, and the tests
analyzer/ + manifests/ — the API-overlay analyzer: Mach-O report, host export database, shim manifests,
and the verdict; `champollion_analyze.py` is its command line
beta/ — everything experimental or in-progress, kept out of the translator's path (see beta/README.md)

Note this is for version 1.0 which is still private as I am currently waiting till I have the time to make the overlay to make the release the reason for this is because my host Macos version is macos 12.0 which already comes with verry few apps I can test this with so I will wate until i have the overlay done to make the release as I dont want to do more beta's of a non functional system

