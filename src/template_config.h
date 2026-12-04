#pragma once
// ============================================================================
// EDIT THIS FILE — this is the ONLY place with your mod's identity.
// After editing, rebuild; all JSON splicers, name hooks, recipe, texture paths
// and archive entries are derived from these values.
// ============================================================================

#define MOD_NAMESPACE      "mymod"          // id namespace, e.g. "mymod"
#define MOD_BLOCK_NAME     "myblock"        // short block name
#define MOD_BLOCK_FULL     "mymod:myblock"  // full id (namespace:name)
#define MOD_TEXTURE_NAME   "myblock"        // texture short name -> textures/blocks/<name>, <name>.png
#define MOD_DISPLAY_NAME   "My Block"       // shown in inventory / recipe book
#define MOD_BLOCK_SOUND    "stone"          // vanilla sound name
#define MOD_BLOCK_ID       4096             // unique runtime block id (< 100000)

// Texture files: <MOD_TEXTURE_NAME>.png, embedded in sample_texture.h.
// Any power-of-two square size is supported (16/32/64/128/256/512 px),
// RGBA8, non-interlaced. Keep all tiles in one atlas the same size.

// Recipe: 3x3 pattern rows and the two ingredient ids ('A' and 'B').
#define MOD_RECIPE_ROW0    "AAA"
#define MOD_RECIPE_ROW1    "ABA"
#define MOD_RECIPE_ROW2    "AAA"
#define MOD_INGREDIENT_A   "minecraft:oak_planks"
#define MOD_INGREDIENT_B   "minecraft:stone"

// ============================================================================
// STAIRS (data-driven, added in 1.1.0)
// ============================================================================
// Full cubes use MOD_NAMESPACE ("waytoomanyblocks:") above.
// Stairs are vanilla-pack data-driven blocks, so their identifiers MUST start
// with "minecraft:" and MUST carry the "smb_" prefix: minecraft:smb_<name>.
// They live in src/stair_defs.h (generated arrays) and vanilla_1.26.50 BP/RP
// JSON is patched in RAM. See ADDING_STAIRS.md and src/stairs_template.h.
#define MOD_STAIR_PREFIX      "smb_"
#define MOD_STAIR_ID_FIRST    4500
#define MOD_STAIR_COUNT       105
