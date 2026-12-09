# Changelog

## 1.4.1

- **Minecraft 1.26.70 support added; 1.26.66 support retained.** Both builds are
  selected at runtime by GNU build-id (1.26.66 `e96ddd68…`, 1.26.70
  `c49cfa3e…`), each with its own verified cached-RVA table, data addresses
  (vtables, BlockGraphics vector, wall State objects, loot vtable) and struct
  offsets. Other 1.26.x builds still fall back to the original signature scan.
- 1.26.70 changed `HashedString` from 0x28 to 0x30 bytes (hash@0, string@8,
  variant tag@32, lastMatch@40), shifting BlockLegacy/Item fields. The mod now
  builds 1.26.70 hashed strings locally (game string `__init` + the same
  FNV-1 hash) and reads the wall flag byte from the vanilla wall block.
- Creative-inventory signatures regenerated for 1.26.70; `getFullItemName`
  changed to a by-value return there and is wrapped behind the existing
  reference-returning binding.
- Recipe crafting-tag entries grew from 0x28 to 0x30 bytes on 1.26.70; the
  deep-copy stride follows the build.

## 1.4.0

- **638 total blocks**, including 49 native walls.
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
