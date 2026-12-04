#pragma once

#include "creative_inventory/creative_inventory.hpp"

namespace creative_inventory {

class PreloaderCreativeHook {
public:
    using Callback = void (*)(
        CreativeInventory& api,
        void* initializer,
        void const* worldVersion,
        void* userData
    );

    PreloaderCreativeHook() = default;
    PreloaderCreativeHook(PreloaderCreativeHook const&) = delete;
    PreloaderCreativeHook& operator=(PreloaderCreativeHook const&) = delete;
    ~PreloaderCreativeHook();

    Status install(
        CreativeInventory& api,
        Callback callback,
        void* userData = nullptr,
        int priority = 200
    );

    void uninstall() noexcept;
    [[nodiscard]] bool installed() const noexcept { return mInstalled; }

private:
    static void detour(void* initializer, void const* worldVersion);

    CreativeInventory* mApi{};
    Callback mCallback{};
    void* mUserData{};
    EngineBindings::AddLooseCreativeItemsFn mOriginal{};
    bool mInstalled{};

    static PreloaderCreativeHook* sInstance;
};

}
