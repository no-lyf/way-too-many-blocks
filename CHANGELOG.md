# Changelog

## 1.4.0

- **740 total blocks** shipped: 390 full blocks, 105 stairs, 98 slabs, 98 double slabs and 49 native walls.
- **Added 49 new walls** with native wall geometry, 3D wall inventory icons, connecting arms, correct wall textures, proper hardness/tool stats and survival drops.
- **Added 49 wall recipes**; the mod now ships **521 recipes** in total.
- Fixed wall rendering and culling: no x-ray holes, no hollow side faces and no full-cube wall icons.
- Fixed wall hardness, pickaxe/shovel tool behaviour and wall loot-table binding.
- Removed the five mushroom/fungus colony wall experiments; they are not part of this release.
- **Way Too Many Blocks source release**: clean source, vendored build dependencies and a release-only GitHub Actions workflow are included.

## 1.1.0

- Startup: native hook targets for the verified game build are now resolved from cached, validated offsets instead of scanning the game library on every launch. Signature scanning remains as a fallback for other builds.
- World load: patched asset archives are cached and returned directly on reopen; JSON snippets and translations are built once instead of on every parse; recipe registration uses a fast forward path after the first vanilla call.
- Removed 173 unused texture entries, reducing the embedded set from 543 to 370.
- Removed all developer diagnostics from release builds. Logcat is limited to two status lines and genuine error reports.
- Reduced native module size from 1,028,184 bytes to 792,408 bytes.
- Manifest version updated so LeviLauncher displays 1.1.0.

## 1.0.0

- Initial release with 390 blocks, textures, names and shaped recipes.
