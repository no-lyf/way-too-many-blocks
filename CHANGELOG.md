# Changelog

## 1.1.0

- Startup: native hook targets for the verified game build are now resolved from cached, validated offsets instead of scanning the game library on every launch. Signature scanning remains as a fallback for other builds.
- World load: patched asset archives are cached and returned directly on reopen; JSON snippets and translations are built once instead of on every parse; recipe registration uses a fast forward path after the first vanilla call.
- Removed 173 unused texture entries, reducing the embedded set from 543 to 370.
- Removed all developer diagnostics from release builds. Logcat is limited to two status lines and genuine error reports.
- Reduced native module size from 1,028,184 bytes to 792,408 bytes.
- Manifest version updated so LeviLauncher displays 1.1.0.

## 1.0.0

- Initial release with 390 blocks, textures, names and shaped recipes.
