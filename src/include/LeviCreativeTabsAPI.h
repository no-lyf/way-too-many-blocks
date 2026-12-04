/*
 * LeviCreativeTabs public C ABI, version 1.
 *
 * Other native mods use this header to add their own creative inventory tabs.  The ABI
 * exchanges only sized C structs, plain integers and NUL-terminated UTF-8 strings; nothing
 * from the C++ standard library crosses the boundary, so providers may be built with any
 * NDK/libc++ version.  Every input string and array is copied before a call returns.
 *
 * Typical use from another mod (after LeviCreativeTabs has loaded):
 *
 *   const LCT_ApiV1 *api = LCT_LoadApi();
 *   LCT_Provider me = 0;
 *   if (api && api->create_provider("MyMod", &me) == LCT_OK) {
 *       const char *items[] = {"mymod:crusher", "mymod:generator"};
 *       const char *namespaces[] = {"mymod"};
 *       const char *exclude[] = {"mymod:debug_tool"};
 *       LCT_TabV1 tab = LCT_TAB_V1_INIT;
 *       tab.id = "mymod:machines";
 *       tab.fallback_title = "Machines";
 *       tab.icon_texture = "textures/items/mymod_crusher";
 *       tab.include_items = (LCT_StringList){items, 2};
 *       tab.include_namespaces = (LCT_StringList){namespaces, 1};
 *       tab.exclude_items = (LCT_StringList){exclude, 1};
 *       api->upsert_tab(me, &tab);
 *   }
 *   ...
 *   api->destroy_provider(me);   // before your library unloads
 */
#ifndef LEVI_CREATIVE_TABS_API_H
#define LEVI_CREATIVE_TABS_API_H

#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
#define LCT_EXPORT __attribute__((visibility("default")))
#else
#define LCT_EXPORT
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define LCT_ABI_VERSION 1u

/* Opaque provider token issued by create_provider. 0 is never a valid token. */
typedef uint64_t LCT_Provider;
typedef int32_t LCT_Status;

enum {
    LCT_OK = 0,          /* success */
    LCT_INVALID = 1,     /* malformed argument (id, UTF-8, struct size, array, length) */
    LCT_CONFLICT = 2,    /* tab id already owned by another provider */
    LCT_NOT_FOUND = 3,   /* unknown tab id, provider token or index */
    LCT_UNAVAILABLE = 4, /* framework disabled or not initialised */
    LCT_LIMIT = 5,       /* configured capacity exceeded (nothing was truncated) */
    LCT_INTERNAL = 6     /* unexpected internal failure; state unchanged */
};

/* Capability bits returned by capabilities(). */
enum {
    LCT_CAP_REGISTRY = 1u << 0,      /* registry accepts tabs */
    LCT_CAP_ENGINE = 1u << 1,        /* game build verified and hooks active */
    LCT_CAP_JSON_UI = 1u << 2,       /* creative screen UI composition active */
    LCT_CAP_ITEM_TAGS = 1u << 3,     /* include_tags selectors are evaluated */
    LCT_CAP_AUX_SELECTORS = 1u << 4  /* "namespace:name@aux" selectors are evaluated */
};

typedef struct LCT_StringList {
    const char *const *values; /* may be NULL only when count == 0 */
    uint32_t count;
} LCT_StringList;

/*
 * One creative tab definition.
 *  id               required, "namespace:path", lowercase [a-z0-9_.-] (path may also use '/'),
 *                   at most 128 bytes.
 *  title_key        optional localisation key shown as the tab title (resolved by the game's
 *                   label localisation; ship the translation in your resource pack).
 *  fallback_title   required display title (UTF-8, at most 256 bytes); used when title_key is
 *                   empty.
 *  icon_texture     optional texture path inside loaded resource packs, e.g.
 *                   "textures/items/diamond"; when empty the tab shows an item icon.
 *  icon_item        optional "namespace:name[@aux]" whose item icon (as drawn in the inventory)
 *                   is shown on the tab. When both icon fields are empty the tab picks a member
 *                   item automatically: spawn egg, weapon, head/skull, tool, armor, food, then
 *                   the first member in creative order.
 *  priority         lower values are shown first; ties are ordered by id.
 *  include_items    item identifiers "namespace:name" or "namespace:name@aux" (aux 0..32767).
 *  include_namespaces  every creative item whose identifier namespace matches.
 *  include_tags     item tags such as "minecraft:is_food".
 *  exclude_items    identifiers (optionally @aux) removed from the result; exclusions win.
 *  include_categories / include_kinds  more OR selectors: the item's vanilla creative category
 *                   or kind (block item, food/tool/weapon/armor tags or names, spawn eggs, heads).
 *  only_*           AND filters applied after the selectors: every non-empty list must contain a
 *                   match. With no OR selector at all, the filters select from every creative item,
 *                   e.g. only_namespaces = {"mypack"} + only_kinds = {"food"} = mypack's food.
 *  hide_when_empty  keep the tab hidden until at least one creative item matches.
 * Selectors are combined with OR; an empty selector set (and no only_* filter) matches nothing.
 */
typedef struct LCT_TabV1 {
    uint32_t struct_size; /* sizeof(LCT_TabV1) */
    const char *id;
    const char *title_key;
    const char *fallback_title;
    const char *icon_texture;
    int32_t priority;
    LCT_StringList include_items;
    LCT_StringList include_namespaces;
    LCT_StringList include_tags;
    LCT_StringList exclude_items;
    /* Added in 1.0.3 (read only when struct_size covers it; older callers stay valid). */
    const char *icon_item;
    /* Added in 1.0.4 (read only when struct_size == sizeof(LCT_TabV1) of 1.0.4 or later). */
    LCT_StringList include_categories; /* "construction", "nature", "equipment", "items" */
    LCT_StringList include_kinds;      /* "blocks", "food", "tools", "weapons", "armor",
                                          "spawn_eggs", "heads" */
    LCT_StringList only_items;         /* "only" filters: every non-empty list must match */
    LCT_StringList only_namespaces;
    LCT_StringList only_tags;
    LCT_StringList only_categories;
    LCT_StringList only_kinds;
    uint32_t hide_when_empty;          /* nonzero: hidden while no creative item matches */
    /* Added in 1.0.6: Java style sections ("building_blocks", "colored_blocks", "natural_blocks",
       "functional_blocks", "redstone", "tools", "combat", "food", "ingredients", "spawn_eggs"). */
    LCT_StringList include_sections;
    LCT_StringList only_sections;
    /* Added in 1.0.7: add-on item groups, as the add-on's item catalog / menu_category.group
       names them ("mypack:itemGroup.gems", "itemGroup.name.sword"); "none" = items without a
       group. exclude_* remove items even when another selector matches. */
    LCT_StringList include_groups;
    LCT_StringList only_groups;
    LCT_StringList exclude_groups;
    LCT_StringList exclude_kinds;
} LCT_TabV1;

#define LCT_TAB_V1_INIT                                                                     \
    {(uint32_t)sizeof(LCT_TabV1), 0, 0, 0, 0, 0, {0, 0}, {0, 0}, {0, 0}, {0, 0}, 0, {0, 0}, \
     {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, 0, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}}

/* Read-only view of one published tab (copied into caller storage). */
typedef struct LCT_TabInfoV1 {
    uint32_t struct_size; /* sizeof(LCT_TabInfoV1) */
    char id[132];
    char title[260];
    char owner[132];
    int32_t priority;
    uint32_t page;  /* 1-based creative page that shows this tab (page 0 = vanilla tabs) */
    uint32_t slot;  /* 0..3 position on that page */
} LCT_TabInfoV1;

typedef struct LCT_ApiV1 {
    uint32_t struct_size;
    uint32_t abi_version;
    /* Creates a provider bound to the calling shared library (identified by the loader, not
       by the string).  owner_name is a display label for diagnostics. */
    LCT_Status (*create_provider)(const char *owner_name, LCT_Provider *out_provider);
    /* Removes every tab of the provider and invalidates the token. */
    LCT_Status (*destroy_provider)(LCT_Provider provider);
    /* Adds or atomically replaces one tab owned by the provider. */
    LCT_Status (*upsert_tab)(LCT_Provider provider, const LCT_TabV1 *tab);
    LCT_Status (*remove_tab)(LCT_Provider provider, const char *id);
    LCT_Status (*remove_provider_tabs)(LCT_Provider provider);
    /* Increments on every successful mutation of the published tab list. */
    uint64_t (*registry_generation)(void);
    /* Number of tabs currently published (all sources). */
    uint32_t (*tab_count)(void);
    LCT_Status (*get_tab_info)(uint32_t index, LCT_TabInfoV1 *out_info);
    uint32_t (*capabilities)(void);
} LCT_ApiV1;

/* Returns the framework-owned immutable function table, or NULL for an unsupported ABI. */
LCT_EXPORT const LCT_ApiV1 *LCT_GetAPI(uint32_t requested_abi);

#ifdef __cplusplus
}
#endif

/* Optional helper for consumers: resolves LCT_GetAPI from the loaded framework library. */
#if defined(__ANDROID__) && !defined(LCT_NO_LOADER_HELPER)
#include <dlfcn.h>
static inline const LCT_ApiV1 *LCT_LoadApi(void) {
    typedef const LCT_ApiV1 *(*GetApiFn)(uint32_t);
    void *handle = dlopen("libLeviCreativeTabs.so", RTLD_NOW | RTLD_NOLOAD);
    GetApiFn fn = 0;
    if (handle) {
        fn = (GetApiFn)dlsym(handle, "LCT_GetAPI");
    }
    if (!fn) {
        fn = (GetApiFn)dlsym(RTLD_DEFAULT, "LCT_GetAPI");
    }
    const LCT_ApiV1 *api = fn ? fn(LCT_ABI_VERSION) : 0;
    if (handle) {
        dlclose(handle); /* RTLD_NOLOAD handle: only drops the extra reference */
    }
    return api;
}
#endif

#endif /* LEVI_CREATIVE_TABS_API_H */
