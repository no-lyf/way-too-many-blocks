#pragma once
// ============================================================================
// STAIR AUTHORING TEMPLATE (documentation only — NOT included by FinalMod.cpp)
// ============================================================================
// Copy this block into src/stair_defs.h arrays when adding a stair. Every array
// must stay index-paired with the others; ids are 4500 + index.
//
// 1) src/smb_stairs.h (source list):
//    {"somemoreblocks:<name>_stairs", "<sound>", "<texture>", <cubeIndex>,
//     "somemoreblocks:<baseCube>", "<Display Name>"},
//
// 2) src/stair_defs.h — kStairDefs[k]:
//    {"smb_<name>", "minecraft:smb_<name>", "<texture>", "<Display Name>",
//     4500+k, "<vanilla base block>", "<baseCube>", "<sound>"},
//
// 3) kStairBpJson[k] — exact 1.26.50 schema:
// {"format_version":"1.26.50","minecraft:block":{"description":{
//  "identifier":"minecraft:smb_<name>",
//  "internal_vanilla_data":{"block_id":4500+k,"material":"solid",
//    "requires_correct_tool_for_drops":true,
//    "block_archetype":{"stair_block":{"base_block":"<vanilla base block>"}}},
//  "menu_category":{"category":"construction","group":"minecraft:itemGroup.name.stairs"}},
//  "components":{
//    "minecraft:tags":["<destructible tag>"],
//    "minecraft:destructible_by_mining":{"seconds_to_destroy":1.8},
//    "minecraft:destructible_by_explosion":{"explosion_resistance":1.8},
//    "minecraft:redstone_conductivity":{"redstone_conductor":false,"allows_wire_to_step_down":true},
//    "minecraft:map_color":"#FFFFFF",
//    "minecraft:liquid_detection":{"detection_rules":[{"liquid_type":"water",
//      "can_contain_liquid":true,"on_liquid_touches":"blocking"}]},
//    "minecraft:destruction_particles":{"particle_count":48},
//    "minecraft:support":{"shape":"stair"},
//    "minecraft:chest_obstruction":{"obstruction_rule":"never"},
//    "minecraft:instrument_sound":{"up":"note.bd"}}}}
//
// 4) kStairRpEntry[k]:  "\"smb_<name>\":{\"textures\":\"<texture>\",\"sound\":\"<sound>\"},"
// 5) kStairLang[k]:     "\"tile.smb_<name>.name\":\"<Display Name>\",\"item.smb_<name>.name\":\"<Display Name>\","
// 6) kStairEntryName[k]:"smb_<name>.block.json"   kStairPath[k]:"blocks/smb_<name>.block.json"
// 7) src/smb_recipes.h: {"minecraft:smb_<name>",4,3,3,
//      {"#"," "," ","#","#"," ","#","#","#"},1,
//      {{"#","somemoreblocks:<baseCube>"},{nullptr,nullptr} x15}},
//
// RULES
// - identifier MUST start with "minecraft:" (schema regex ^minecraft:.*$).
// - final name MUST be prefixed "smb_" to avoid vanilla collisions.
// - texture MUST exist in kSmbTextures[] (active terrain_texture + blocks.brarchive).
// - block_id MUST be unique, 4500..4604 for the current 105 stairs.
// - never insert in the middle; append and regenerate all parallel arrays.
// - never ship RP/BP/PNG files; everything is patched in RAM.
