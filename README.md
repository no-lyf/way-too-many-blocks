# Way Too Many Blocks

A native LeviLauncher mod that adds 390 blocks to Minecraft Bedrock 1.26.x on ARM64 devices. The module registers its blocks, items, recipes, textures and names at runtime — no resource pack or behavior pack installation is required.

## Requirements

- Minecraft Bedrock 1.26.x, ARM64 build
- LeviLauncher with `preload-native` mod support
- Android device with an ARM64 processor

## Installation

1. Download `WayTooManyBlocks-<version>-arm64-v8a.levipack` from the [Releases](../../releases) page.
2. Open the `.levipack` with LeviLauncher, or copy it into the launcher's mods folder.
3. Launch Minecraft through LeviLauncher and enable the mod if prompted.
4. Enter a world. The added blocks and their items appear in the Creative inventory, and matching shaped recipes are available in survival.

## Features

- 390 blocks with textures, display names and shaped recipes
- Blocks and items are registered per world, including after save-and-quit
- All assets are embedded in the native module; nothing extra is shipped
- Minimal startup and world-load logging

## Versions

| Version | Notes |
| --- | --- |
| 1.1.0 | Current release. Faster startup and world load, smaller module. |
| 1.0.0 | Initial release. |

See [CHANGELOG.md](CHANGELOG.md) for details.

## Support

Supported target: Minecraft Bedrock 1.26.x (ARM64) with LeviLauncher. Other versions and architectures are not supported.

## Credits

Author: **no_lyf**
