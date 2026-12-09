# Way Too Many Blocks

A native LeviLauncher mod that adds **638 blocks** to Minecraft Bedrock 1.26.x on ARM64 devices. The module registers blocks, items, recipes, textures, names, walls and loot at runtime — no separate resource/behavior pack installation is required.

## 1.4.1 highlights

- **Minecraft 1.26.70 and 1.26.66 both supported** (selected by game build-id at runtime)

## 1.4.0 highlights

- **638 blocks total**
- **49 native walls**
- **521 recipes**, including 49 wall recipes
- Native wall geometry with 3D inventory icons, connecting arms, correct textures, hardness/tool stats and survival drops
- No x-ray holes and no hollow wall faces
- Clean release build only — diagnostics are compiled out

## Requirements

- Minecraft Bedrock **1.26.66** or **1.26.70**, ARM64 build (the correct backend is selected automatically by game build-id; other 1.26.x builds use the signature-scan fallback)
- LeviLauncher with `preload-native` mod support
- Android device with an ARM64 processor

## Installation

1. Download `WayTooManyBlocks-1.4.1-arm64-v8a.levipack` from the [Releases](../../releases) page.
2. Open the `.levipack` with LeviLauncher, or copy it into the launcher's mods folder.
3. Launch Minecraft through LeviLauncher and enable the mod if prompted.
4. Enter a world. The blocks, walls, items and recipes are registered per world.

## Build locally

```bash
export NDK=/path/to/android-ndk-r28c
bash build_release.sh
```

The output is `dist/WayTooManyBlocks-1.4.1-arm64-v8a.levipack`.

All build dependencies used by this repository are vendored under `third_party/`:

- `fmt` headers
- LeviLauncher preloader headers (`pl/`)
- ShadowHook header + ARM64 static library and glue object

## GitHub Actions release

The workflow in `.github/workflows/release.yml`:

- builds the clean release on every push to `main` or manual dispatch;
- uploads the `.levipack` as a workflow artifact;
- builds and publishes the GitHub Release when a `v*` tag is pushed.

## Versions

| Version | Notes |
| --- | --- |
| 1.4.1 | Current release. Adds Minecraft 1.26.70 support (1.26.66 retained). |
| 1.4.0 | 49 native walls, 521 recipes, clean source. |
| 1.1.0 | Faster startup and world load, smaller module. |
| 1.0.0 | Initial release. |

See [CHANGELOG.md](CHANGELOG.md) for details.

## Credits

Author: **no_lyf**
