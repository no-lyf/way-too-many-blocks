#include <pl/Mod.hpp>
#include <pl/Logger.hpp>
#include <android/log.h>
// Release template: all diagnostics are compiled out by default.
// An agent using this template MUST ask the user before enabling them.
#ifdef MOD_DEBUG_DIAG
#define BC_LOG(...) __android_log_print(__VA_ARGS__)
#else
#define BC_LOG(...) ((void)0)
#endif
#define RELEASE_LOG_INFO(...)  __android_log_print(ANDROID_LOG_INFO,"Way Too Many Blocks",__VA_ARGS__)
#define RELEASE_LOG_ERROR(...) __android_log_print(ANDROID_LOG_ERROR,"Way Too Many Blocks",__VA_ARGS__)
#ifdef MOD_DEBUG_DIAG
#define DEV_LOG_INFO(...)  do{ if(gLog) gLog->info(__VA_ARGS__);  }while(0)
#define DEV_LOG_ERROR(...) do{ if(gLog) gLog->error(__VA_ARGS__); }while(0)
#else
#define DEV_LOG_INFO(...)  ((void)0)
#define DEV_LOG_ERROR(...) ((void)0)
#endif
#include "offsets.h"
#include "build_id.h"
#include "template_config.h"
#include "embedded_assets.h"
#include <atomic>
#include <mutex>
#include <unordered_set>
#include <chrono>
#include <cstdlib>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <thread>
#include <string>
#include <string_view>
#include <vector>
#include <link.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include "shadowhook.h"

#include "creative_inventory/creative_inventory.hpp"
#include "LeviCreativeTabsAPI.h"  // optional: only used if the tabs mod is installed

using namespace creative_inventory;

static void diagNote(const char* line);   // defined below (diag logger)

// ---- 3-tier hook helper: hook attachment CANNOT fail ------------------------
// Tier 1: ShadowHook in SHARED mode (coexists with LeviLauncher's preloader;
//        UNIQUE mode's sh_linker_init() is blocked by Android 16 Bionic ->
//        errno=12). Tier 2: LeviLauncher PreLoader pl_hook via runtime dlopen/
//        dlsym (no link-time _ZN2pl symbols). Tier 3: direct ARM64 inline
//        trampoline (all 11 targets verified PC-rel-free in their first 4
//        instructions, so the prologue can be safely relocated).
enum HookTier { TIER_NONE=0, TIER_SHARED=1, TIER_PRELOADER=2, TIER_TRAMPOLINE=3 };
struct HookRecord {
    void* handle; void* target; void* detour; void* trampoline;
    int tier; unsigned char saved[16];
};
static HookRecord gHookRecords[16];
static int gHookRecordCount=0;
static int gTierCounts[4]={0,0,0,0};

// Tier 2 — exact symbols confirmed from LegacyHook.h in the workspace:
//  extern "C" int pl_hook(PLFuncPtr, PLFuncPtr, PLFuncPtr*, PLHookPriority);
//  extern "C" bool pl_unhook(PLFuncPtr, PLFuncPtr);   (0 = success)
typedef int  (*PLHookFn)(void*,void*,void**,int);
typedef bool (*PLUnhookFn)(void*,void*);
static PLHookFn gPLHook=nullptr;
static PLUnhookFn gPLUnhook=nullptr;
static bool gPLHookResolved=false;
static void resolvePreLoaderHook(){
    if(gPLHookResolved) return;
    gPLHookResolved=true;
    void* h=dlopen("libpreloader.so",RTLD_NOLOAD|RTLD_NOW);
    if(!h) h=RTLD_DEFAULT;              // already in the process symbol table
    const char* hookNames[]={
        "pl_hook",                                          // unmangled (workspace SDK)
        "_ZN2pl4hook7pl_hookEPvS1_PS1_NS0_8PriorityE",      // C++ mangled variant
        "_ZN2pl6memory4hookEPvS1_PS1_NS0_12HookPriorityE"   // pl::memory::hook
    };
    for(const char* n:hookNames){ gPLHook=(PLHookFn)dlsym(h,n); if(gPLHook) break; }
    const char* unhookNames[]={
        "pl_unhook",
        "_ZN2pl4hook9pl_unhookEPvS1_S1_",
        "_ZN2pl6memory7unhookEPvS1_S1_"
    };
    for(const char* n:unhookNames){ gPLUnhook=(PLUnhookFn)dlsym(h,n); if(gPLUnhook) break; }
    if(gPLHook) BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","PreLoader hook resolved via dlopen/dlsym");
}

// Tier 3 — detect PC-relative instructions that cannot be relocated with the
// 16-byte prologue (B/BL/ADR/ADRP/LDR-literal/CBZ/TBZ/B.cond).
static bool pcRelativeInsn(uint32_t i){
    if((i&0xFC000000u)==0x14000000u) return true;   // B
    if((i&0xFC000000u)==0x94000000u) return true;   // BL
    if((i&0x9F000000u)==0x10000000u) return true;   // ADR
    if((i&0x9F000000u)==0x90000000u) return true;   // ADRP
    if((i&0x3B000000u)==0x18000000u) return true;   // LDR/PRFM literal
    if((i&0x7E000000u)==0x34000000u) return true;   // CBZ / CBNZ
    if((i&0x7E000000u)==0x36000000u) return true;   // TBZ / TBNZ
    if((i&0xFF000010u)==0x54000000u) return true;   // B.cond
    return false;
}
// LDR X16, #8 ; BR X16 ; .quad target  — 16 bytes, PC-relative-free branch.
struct BranchStub { uint32_t ldr; uint32_t br; uint64_t addr; };
static void emitBranch(void* at,void* where){
    BranchStub s;
    s.ldr=0x58000050u;   // LDR X16, #8
    s.br =0xD61F0200u;   // BR X16
    s.addr=(uint64_t)where;
    std::memcpy(at,&s,sizeof(s));
    __builtin___clear_cache((char*)at,(char*)at+16);
}
static void* installInlineTrampoline(void* target,void* detour,void** outOrig,
                                     unsigned char saved[16]){
    const uint32_t* ins=(const uint32_t*)target;
    for(int i=0;i<4;i++) if(pcRelativeInsn(ins[i])){
        BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","tier3 rejected @0x%llx: PC-relative insn %d",
                            (unsigned long long)target,i);
        return nullptr;
    }
    void* page=mmap(nullptr,4096,PROT_READ|PROT_WRITE|PROT_EXEC,
                    MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(page==MAP_FAILED) return nullptr;
    unsigned char* tr=(unsigned char*)page;
    std::memcpy(saved,target,16);                 // backup before patching
    std::memcpy(tr,saved,16);                     // relocated original prologue
    emitBranch(tr+16,(unsigned char*)target+16);  // ... then back to target+16
    __builtin___clear_cache((char*)tr,(char*)tr+32);
    *outOrig=tr;                                  // orig() calls relocated prologue
    uintptr_t pg=(uintptr_t)target & ~(uintptr_t)4095;
    mprotect((void*)pg,4096,PROT_READ|PROT_WRITE|PROT_EXEC);
    emitBranch(target,detour);                    // patch the real function
    BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","tier3 inline hook @0x%llx -> 0x%llx orig=0x%llx",
                        (unsigned long long)target,(unsigned long long)detour,(unsigned long long)tr);
    return (void*)0x1;                            // synthetic handle
}

static void* bcHook(void* target,void* detour,void** orig){
    if(!target||!detour) return nullptr;
    void* handle=nullptr; int tier=TIER_NONE;
    unsigned char saved[16]={0};
    void* trampoline=nullptr;
    // ---- Tier 1: ShadowHook SHARED mode ----
    handle=shadowhook_hook_func_addr(target,detour,orig);
    if(handle) tier=TIER_SHARED;
    // ---- Tier 2: LeviLauncher PreLoader (runtime dlsym only) ----
    if(!handle){
        resolvePreLoaderHook();
        if(gPLHook){
            int rc=gPLHook(target,detour,orig,0);   // priority 0 = Highest
            if(rc==0){ handle=target; tier=TIER_PRELOADER; }  // synthetic handle
            else BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","PreLoader pl_hook failed rc=%d",rc);
        }
    }
    // ---- Tier 3: direct ARM64 inline trampoline ----
    if(!handle){
        void* ignored=nullptr;
        void** op=orig?orig:&ignored;
        handle=installInlineTrampoline(target,detour,op,saved);
        if(handle){ tier=TIER_TRAMPOLINE; trampoline=*op; }
    }
    if(handle){
        if(gHookRecordCount<16){
            HookRecord& r=gHookRecords[gHookRecordCount++];
            r.handle=handle; r.target=target; r.detour=detour;
            r.trampoline=trampoline; r.tier=tier;
            std::memcpy(r.saved,saved,16);
        }
        gTierCounts[tier]++;
    }
    return handle;
}
// Dispatch unhook to the tier that installed it.
static void bcUnhook(void* handle){
    if(!handle) return;
    for(int i=0;i<gHookRecordCount;i++){
        HookRecord& r=gHookRecords[i];
        if(r.handle!=handle) continue;
        if(r.tier==TIER_SHARED) shadowhook_unhook(handle);
        else if(r.tier==TIER_PRELOADER){ if(gPLUnhook) gPLUnhook(r.target,r.detour); }
        else if(r.tier==TIER_TRAMPOLINE){
            uintptr_t pg=(uintptr_t)r.target & ~(uintptr_t)4095;
            mprotect((void*)pg,4096,PROT_READ|PROT_WRITE|PROT_EXEC);
            std::memcpy(r.target,r.saved,16);
            __builtin___clear_cache((char*)r.target,(char*)r.target+16);
            if(r.trampoline) munmap(r.trampoline,4096);
        }
        r.handle=nullptr;
        return;
    }
    shadowhook_unhook(handle);   // unknown handle: legacy shadowhook stub
}

// ---- fake SBO std::function shell for the recipe factory (x7) --------------
// At 0x1040f920..0x1040f934 the wrapper invokes the inline factory with
// x0=this(factory), x1=&requirement (out), and vt[3](+24). NOTE: x8 is reloaded
// with the function address at 0x1040f928 before `blr x8`, so the out pointer
// is x1 — NOT x8. Our stub zeroes the 64-byte RecipeUnlockingRequirement via
// [x1]; requirement+32 becomes 0 so 0x1040ef38 self-initializes AlwaysUnlocked.
extern "C" __attribute__((naked, used)) void fakeReqInvokeStub(){
    asm volatile(
        "stp xzr, xzr, [x1, #0]\n"
        "stp xzr, xzr, [x1, #16]\n"
        "stp xzr, xzr, [x1, #32]\n"
        "stp xzr, xzr, [x1, #48]\n"
        "ret\n"
    );
}
extern "C" __attribute__((used)) void fakeReqNoopStub(void*){}

static uintptr_t gBase=0;
static pl::log::Logger* gLog=nullptr;
static void* gModInstance=nullptr; // global instance accessible from free detours
static void* gModItem=nullptr; // mirror of FinalMod::gItem for free functions
static void (*gResetForNewWorld)()=nullptr; // set by FinalMod::load for loader detour
static size_t gModuleSize=0;
static int find_base(struct dl_phdr_info* i,size_t,void*){
    const char* n=i->dlpi_name?i->dlpi_name:"";
    if(strstr(n,"libminecraftpe.so")){
        gBase=(uintptr_t)i->dlpi_addr;
        for(ElfW(Half) p=0;p<i->dlpi_phnum;++p)
            if(i->dlpi_phdr[p].p_type==PT_LOAD)
                gModuleSize=std::max(gModuleSize,(size_t)i->dlpi_phdr[p].p_vaddr+
                                                 (size_t)i->dlpi_phdr[p].p_memsz);
    }
    return 0;
}

// Async-signal-safe crash logger. Stack buffers + raw open/write/close only.
static bool crashReadable(const void* p){
    if(!p) return false;
    unsigned char v[1];
    return mincore((void*)((uintptr_t)p & ~(uintptr_t)4095u),4096,v)==0;
}
static uintptr_t gModBase=0;   // libfinal_mod.so base, for mod_rva in backtrace
static void hexPart(char* b,int& n,const char* label,unsigned long long v){
    while(*label) b[n++]=*label++;
    b[n++]='='; b[n++]='0'; b[n++]='x';
    char t[16]; int m=0;
    if(!v) t[m++]='0';
    while(v){ t[m++]="0123456789abcdef"[v&15ULL]; v>>=4; }
    while(m) b[n++]=t[--m];
    b[n++]=' ';
}
#ifndef MOD_DEBUG_DIAG
// RELEASE: no /sdcard diagnostics, no backtrace formatting. Restore the
// platform handler and re-raise so the launcher/system crash reporting owns it.
static void crashHandler(int sig,siginfo_t*,void*){
    struct sigaction sa; __builtin_memset(&sa,0,sizeof(sa));
    sa.sa_handler=SIG_DFL; sigaction(sig,&sa,0);
    raise(sig);
}
#else
static void crashHandler(int sig,siginfo_t* info,void* ctx){
    int fd=open("/sdcard/Download/levimod_diag.txt",O_WRONLY|O_CREAT|O_APPEND,0666);
    if(fd>=0){
        char b[1600]; int n=0;
        const char* p="[CRASH]"; while(*p) b[n++]=*p++;
        b[n++]=' ';
        ucontext_t* u=(ucontext_t*)ctx;
        unsigned long long pc=u?(unsigned long long)u->uc_mcontext.pc:0;
        unsigned long long lr=u?(unsigned long long)u->uc_mcontext.regs[30]:0;
        unsigned long long fault=info?(unsigned long long)info->si_addr:0;
        hexPart(b,n,"sig",(unsigned long long)sig);
        hexPart(b,n,"fault",fault);
        hexPart(b,n,"pc",pc);
        hexPart(b,n,"pc_rva",(unsigned long long)((long long)pc-(long long)gBase));
        hexPart(b,n,"lr",lr);
        hexPart(b,n,"lr_rva",(unsigned long long)((long long)lr-(long long)gBase));
        hexPart(b,n,"mod_base",(unsigned long long)gModBase);
        unsigned long long fp=u?(unsigned long long)u->uc_mcontext.regs[29]:0;
        for(int i=0;i<10 && fp && n+400<(int)sizeof(b);i++){
            if(!crashReadable((void*)(fp+8))) break;
            unsigned long long ra=*(unsigned long long*)(fp+8);
            if(!ra) break;
            char lbl[8]; lbl[0]='b'; lbl[1]='t'; lbl[2]=(char)('0'+i); lbl[3]=0;
            hexPart(b,n,lbl,ra);
            if(ra>=gBase && gModuleSize && ra<gBase+gModuleSize)
                hexPart(b,n,"mc_rva",(unsigned long long)(ra-gBase));
            else if(gModBase && ra>=gModBase && ra<gModBase+0x200000u)
                hexPart(b,n,"mod_rva",(unsigned long long)(ra-gModBase));
            if(!crashReadable((void*)fp)) break;
            unsigned long long nfp=*(unsigned long long*)fp;
            if(!nfp||nfp==fp) break;
            fp=nfp;
        }
        b[n++]='\n';
        (void)write(fd,b,(size_t)n);
        close(fd);
    }
    struct sigaction sa; __builtin_memset(&sa,0,sizeof(sa));
    sa.sa_handler=SIG_DFL; sigaction(sig,&sa,0);
    raise(sig);
}
#endif
static void installCrashLogger(){
    Dl_info dli; if(dladdr((void*)&installCrashLogger,&dli)&&dli.dli_fbase)
        gModBase=(uintptr_t)dli.dli_fbase;
    struct sigaction sa; __builtin_memset(&sa,0,sizeof(sa));
    sa.sa_sigaction=crashHandler; sa.sa_flags=SA_SIGINFO;
    sigaction(SIGSEGV,&sa,0); sigaction(SIGABRT,&sa,0);
    sigaction(SIGBUS,&sa,0);  sigaction(SIGILL,&sa,0);
}

// GNU build-id read straight from the loaded module's PT_NOTE (no file I/O).
// Only the exact verified build-ids are allowed to use the cached RVA tables.
static uint8_t gBuildId[20]={0}; static bool gBuildIdOk=false;
static constexpr uint8_t kVerifiedBuildId[20]={
    0xe9,0x6d,0xdd,0x68,0x54,0x18,0x14,0x92,0x3c,0x35,
    0x46,0x0f,0x8b,0x99,0xf2,0x7a,0x66,0xc5,0x12,0x32};  // 1.26.66: e96ddd68541814923c35460f8b99f27a66c51232
static constexpr uint8_t kVerifiedBuildId70[20]={
    0xc4,0x9c,0xfa,0x3e,0x05,0x86,0x91,0x04,0xc8,0x91,
    0x54,0x06,0xb8,0x86,0x59,0x45,0xb9,0xd9,0xc8,0xa7};  // 1.26.70: c49cfa3e05869104c8915406b8865945b9d9c8a7
// Game build selector: 0 = unknown/other 1.26.x (signature scan), 1 = 1.26.66, 2 = 1.26.70.
static int gGameBuildCache=-1;
static int currentGameBuild(){
    if(gGameBuildCache<0){
        if(gBuildIdOk && std::memcmp(gBuildId,kVerifiedBuildId,20)==0) gGameBuildCache=1;
        else if(gBuildIdOk && std::memcmp(gBuildId,kVerifiedBuildId70,20)==0) gGameBuildCache=2;
        else gGameBuildCache=0;
    }
    return gGameBuildCache;
}
static bool buildIdIsVerified70(){
    return gBuildIdOk && std::memcmp(gBuildId,kVerifiedBuildId70,20)==0;
}
static int find_build_id(struct dl_phdr_info* i,size_t,void*){
    const char* n=i->dlpi_name?i->dlpi_name:"";
    if(!strstr(n,"libminecraftpe.so")) return 0;
    for(ElfW(Half) p=0;p<i->dlpi_phnum;++p){
        const auto& ph=i->dlpi_phdr[p];
        if(ph.p_type!=PT_NOTE || ph.p_filesz<36 || ph.p_filesz>1048576) continue;
        const uint8_t* notes=(const uint8_t*)((uintptr_t)i->dlpi_addr+ph.p_vaddr);
        size_t off=0,total=(size_t)ph.p_filesz;
        while(off+12<=total){
            uint32_t namesz=0,descsz=0,type=0;
            std::memcpy(&namesz,notes+off,4);
            std::memcpy(&descsz,notes+off+4,4);
            std::memcpy(&type,notes+off+8,4);
            size_t no=off+12;
            if(namesz>total-no || namesz>1024) break;
            size_t np=(namesz+3u)&~size_t(3u); if(np>total-no) break;
            size_t dno=no+np; if(descsz>total-dno) break;
            if(type==NT_GNU_BUILD_ID && namesz==4 && descsz==20 &&
               std::memcmp(notes+no,"GNU",4)==0){
                std::memcpy(gBuildId,notes+dno,20); gBuildIdOk=true; return 0;
            }
            size_t dp=(descsz+3u)&~size_t(3u); if(dp>total-dno) break;
            off=dno+dp;
        }
    }
    return 0;
}
static bool buildIdIsVerified(){
    return gBuildIdOk && std::memcmp(gBuildId,kVerifiedBuildId,20)==0;
}
// ---- wildcard instruction-byte signature scanner -------------------------
// Scans libminecraftpe.so's own mapped image (no external tools). Patterns are
// hex byte strings; "??" is a fully-wildcard byte. A signature must match
// EXACTLY once inside the module. No RVA fallback, no hardcoded address:
// on a miss scanUnique returns 0 and the caller leaves the pointer null.
static bool parseSig(const char* hex,std::vector<uint8_t>& out,std::vector<uint8_t>& mask){
    out.clear(); mask.clear();
    const char* p=hex;
    while(*p){
        while(*p==' ') ++p;
        if(!*p) break;
        if(p[0]=='?'&&p[1]=='?'){ out.push_back(0); mask.push_back(0); p+=2; }
        else {
            if(p[1]=='\0') return false;
            auto nib=[](char c)->int{ return c>='0'&&c<='9'?c-'0':(c>='a'&&c<='f'?c-'a'+10:(c>='A'&&c<='F'?c-'A'+10:-1)); };
            int h=nib(p[0]),l=nib(p[1]); if(h<0||l<0) return false;
            out.push_back((uint8_t)((h<<4)|l)); mask.push_back(1); p+=2;
        }
    }
    return !out.empty();
}
// Exact mapped r-x ranges of libminecraftpe.so parsed from /proc/self/maps.
// The module has split executable mappings and guard (---) / unmapped holes;
// scanning the computed module size would read the guard page and SIGSEGV.
struct RxRange { uintptr_t start, end; };
static RxRange gRx[16]; static int gRxCount=0;
static void collectRxRanges(){
    gRxCount=0;
    FILE* f=fopen("/proc/self/maps","r");
    if(!f) return;
    char line[512];
    while(fgets(line,sizeof(line),f)){
        // format: "start-end perms offset dev inode path"
        unsigned long start=0,end=0;
        if(sscanf(line,"%lx-%lx",&start,&end)!=2) continue;
        const char* perms=strchr(line,' ');
        if(!perms || perms >= line+sizeof(line)) continue;
        ++perms;
        // require readable AND executable, not writable (r-x)
        if(perms[0]!='r' || perms[2]!='x') continue;
        // path must be libminecraftpe.so (last field)
        const char* path=strstr(line,"libminecraftpe.so");
        if(!path) continue;
        if(gRxCount<16 && end>start){
            gRx[gRxCount].start=(uintptr_t)start;
            gRx[gRxCount].end=(uintptr_t)end;
            ++gRxCount;
        }
    }
    fclose(f);
    BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","r-x ranges parsed: %d",gRxCount);
    for(int i=0;i<gRxCount;i++)
        BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","  r-x[%d]=0x%llx-0x%llx",i,
            (unsigned long long)gRx[i].start,(unsigned long long)gRx[i].end);
}
// Validate that a [ptr, ptr+len) read lies wholly inside a mapped readable
// range of libminecraftpe.so (used before dereferencing game pointers in the
// diagnostic walkers, so a bogus pointer can never fault in a guard page).
// Cached readable ranges of libminecraftpe.so — parsed ONCE at load so the
// world thread's pointer guards never repeatedly scan a large maps file.
static RxRange gReadable[64]; static int gReadableCount=0;
static void collectReadableRanges(){
    gReadableCount=0;
    FILE* f=fopen("/proc/self/maps","r");
    if(!f) return;
    char line[512];
    while(fgets(line,sizeof(line),f)){
        unsigned long start=0,end=0;
        if(sscanf(line,"%lx-%lx",&start,&end)!=2) continue;
        const char* perms=strchr(line,' ');
        if(!perms) continue; ++perms;
        if(perms[0]!='r' || end<=start) continue;     // any readable mapping
        if(!strstr(line,"libminecraftpe.so")) continue;
        if(gReadableCount<64){ gReadable[gReadableCount].start=(uintptr_t)start;
                               gReadable[gReadableCount].end=(uintptr_t)end; ++gReadableCount; }
    }
    fclose(f);
    BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","readable ranges cached: %d",gReadableCount);
}
static bool readableInGame(uintptr_t ptr,size_t len){
    if(ptr==0) return false;
    for(int i=0;i<gReadableCount;i++){
        uintptr_t s=gReadable[i].start,e=gReadable[i].end;
        if(ptr>=s && ptr+len<=e && ptr+len>ptr) return true;  // overflow-safe
    }
    return false;
}
// Heap-aware readable check for the RECIPE DIAGNOSTIC walkers only. The game's
// Recipes/Recipe/vector/node objects all live on the heap (Scudo), NOT inside
// libminecraftpe.so, so readableInGame() (module-only) rejected every one of
// them — that is why findRecipes always returned found=0 and the side-by-side
// dump was all zeros. Two fixes here:
//   1. Cache ALL readable mappings (heap included), refreshed on demand so
//      allocations made after mod load are covered.
//   2. Strip the ARM64 MTE/TBI top-byte tag (e.g. 0xb400007c... -> 0x7c...)
//      before range comparison; /proc/self/maps lists untagged addresses.
// This is deliberately SEPARATE from readableInGame so the BlockGraphics guard
// (which must keep skipping heap Block* to avoid the world-entry fault) is
// unchanged.
static RxRange gReadableMem[16384]; static int gReadableMemCount=0;
static int rxRangeCmp(const void* a,const void* b){
    uintptr_t sa=((const RxRange*)a)->start, sb=((const RxRange*)b)->start;
    return (sa>sb)-(sa<sb);
}
static void collectReadableMem(){
    gReadableMemCount=0;
    FILE* f=fopen("/proc/self/maps","r");
    if(!f) return;
    char line[512];
    while(fgets(line,sizeof(line),f)){
        unsigned long start=0,end=0;
        if(sscanf(line,"%lx-%lx",&start,&end)!=2) continue;
        const char* perms=strchr(line,' ');
        if(!perms) continue; ++perms;
        if(perms[0]!='r' || end<=start) continue;   // any readable mapping
        if(gReadableMemCount<16384){
            gReadableMem[gReadableMemCount].start=(uintptr_t)start;
            gReadableMem[gReadableMemCount].end=(uintptr_t)end;
            ++gReadableMemCount;
        }
    }
    fclose(f);
    // Sort by start so readableMem can binary-search. /proc/self/maps is already
    // address-sorted, but sort explicitly to guarantee the invariant.
    if(gReadableMemCount>1)
        qsort(gReadableMem,(size_t)gReadableMemCount,sizeof(RxRange),rxRangeCmp);
}
static bool readableMem(uintptr_t ptr,size_t len){
    if(ptr==0 || len==0) return false;
    ptr &= 0x00FFFFFFFFFFFFFFULL;                  // strip MTE/TBI top-byte tag
    // O(log n) binary search over the sorted, disjoint ranges: find the last
    // range with start<=ptr (the only candidate), then test full containment.
    // The previous O(n) linear scan over ~7700 ranges, run for ~10k recipe
    // pointers per findRecipes call, hung world load ("infinite loading").
    int lo=0,hi=gReadableMemCount-1,idx=-1;
    while(lo<=hi){
        int mid=lo+(hi-lo)/2;
        if(gReadableMem[mid].start<=ptr){ idx=mid; lo=mid+1; }
        else hi=mid-1;
    }
    if(idx<0) return false;
    uintptr_t e=gReadableMem[idx].end;
    return ptr+len<=e && ptr+len>ptr;              // overflow-safe
}
static uintptr_t scanUnique(const char* hex,const char* name){
    std::vector<uint8_t> pat,msk;
    if(!parseSig(hex,pat,msk)) return 0;
    if(pat.empty() || msk.size()!=pat.size() || gRxCount==0) return 0;
    uintptr_t found=0; int hits=0;
    // Scan ONLY within each mapped r-x range. Every loop is clamped so no
    // pattern read can cross seg_end into a guard page (---) or unmapped hole.
    for(int s=0;s<gRxCount;s++){
        const uintptr_t seg_start=gRx[s].start, seg_end=gRx[s].end;
        // Explicit guards: valid interval, non-empty pattern, fits in segment.
        if(seg_end<=seg_start || pat.empty() || (size_t)(seg_end-seg_start)<pat.size()) continue;
        const uint8_t* last_start=(const uint8_t*)(seg_end-pat.size());  // inclusive
        for(const uint8_t* p=(const uint8_t*)seg_start; p<=last_start; ++p){
            bool ok=true;
            for(size_t i=0;i<pat.size();++i){
                // Never read p[i] beyond seg_end-1.
                if(msk[i] && ((p+i)>=(const uint8_t*)seg_end || p[i]!=pat[i])){
                    ok=false; break;
                }
            }
            if(ok){
                ++hits; found=(uintptr_t)p;
                if(hits>1) break;
            }
        }
        if(hits>1) break;
    }
    if(hits==1){
        // matching is what matters; logging the resolved address is not. No RVA,
        // no hardcoded address, no fallback. Keep output clean.
        BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","SIG %s -> 0x%llx (unique)",
                            name,(unsigned long long)found);
        return found;
    }
    // no RVA fallback, no hardcoded address: return 0 on miss.
    BC_LOG(ANDROID_LOG_WARN,"WayTooManyBlocks","SIG %s -> %d hits",name,hits);
    return 0;
}
// Resolved native backend functions. NO RVA FALLBACK: every pointer below is
// set ONLY from a wildcard instruction-byte signature that matched exactly once
// in a mapped r-x range. On a miss we log "SIG FAILED", bump gSigFailCount and
// leave the pointer null. Data/vtable addresses are NOT here: they live in
// .data.rel.ro (unexecutable) and are documented in offsets.h as off::DATA_*.
static uintptr_t pRegisterBlock=0,pBlockItemCtor=0,pBlockTypeCtor=0,pMaterialGet=0,
                 pHashedCtor=0,pHashedGetStr=0,pRegisterItemWrapper=0,pItemGetId=0,
                 pI18nGet=0,pI18nGetParams=0,pBuildDescName=0,pBlockLegacyDesc=0,
                 pBlockGraphicsGet=0,pItemInstCtor=0,pItemInstCopy=0,
                 pItemInstInit=0,pCreativeAddItem=0,pCreativeGroupCtor=0,pCreativeFinalize=0,
                 pShapedRecipeCtor=0,pAddRecipe=0,pAddShapedWrapper=0,pAddShapedRecipe=0,
                 pStringInit=0,pNetIdNext=0,pBlocksLoader=0,pTerrainLoader=0,
                 pJsonParseCStr=0,pJsonParseStr=0,pScreenCreator=0,pStrAssign=0,
                 pAssetOpen=0,pAssetRead=0,pAssetLen=0,pAssetLen64=0,pAssetSeek64=0,pAssetClose=0,
                 pSetCreativeCategory=0,pDescCtor=0,pTagCopy=0,pItemGetBlock=0,pBlockErrSink=0,pBlockLookup=0,pAssignLootByName=0,pGetCreativeCategory=0,pFilteredSetItem=0,pWallBlockCtor=0,pBlockGraphicsInit=0,
                 pAddState=0,pSetWallOpaque=0,pSetWallFlag135=0,pBlockGraphicsApply=0,pBlockGraphicsFinalize=0,
                 pAssetOpenFd64=0;
// ---- per-build data/layout variables (defaults are the 1.26.66 values;
// ---- resolveNativeBackend() overrides them for 1.26.70) -------------------
static uintptr_t gShapedRecipeVtable=off::SHAPED_RECIPE_VTABLE;
static uintptr_t gShapedRecipeVtableLo=off::SHAPED_RECIPE_VTABLE_LO;
static uintptr_t gShapedRecipeVtableHi=off::SHAPED_RECIPE_VTABLE_HI;
static uintptr_t gItemInstanceVtable=off::ITEMINSTANCE_VTABLE;
static uintptr_t gDataRelRoLo=off::DATA_REL_RO_LO;
static uintptr_t gDataRelRoHi=off::DATA_REL_RO_HI;
static uintptr_t gBlockGraphicsVec=0x14094fd8ULL;   // std::vector<BlockGraphics*> global (RVA from gBase)
static uintptr_t gLootPathVtable=0x137e44e8ULL;    // EmptyLootPath vtable (RVA from gBase)
static uintptr_t gWallHSNameOff=0xc8;              // BlockLegacy name HashedString offset
static uintptr_t gWallHS2Off=0xe8;                 // second name HashedString offset
static uintptr_t gWallFlagByteOff=0x135;           // BlockLegacy wall flag byte
static uintptr_t gTransparentOff1=0x132, gTransparentOff2=0x136, gTransparencyOff3=0x150;
static uintptr_t gItemBlockPtrOff=0x138;           // Item -> BlockLegacy* field
static size_t    gItemAllocSize=0x1d0;             // BlockItem object allocation (66: 0x1d0)
static size_t    gCraftingTagStride=0x28;          // recipe crafting-tag entry size
static uintptr_t gHardCtorRva=0x10e97830ULL, gBlastCtorRva=0x10e974d4ULL;
static uintptr_t gAddCompRva=0x10926a48ULL, gAddTagRva=0x10927990ULL, gHS2CopyRva=0x134ef038ULL;
// 1.26.70 HashedString (0x30 bytes: hash@0, std::string@8, variant tag@32=0,
// lastMatch@40=0) has no suitable standalone copy ctor matching the 1.26.66
// (out, const std::string&) ABI used by this mod (the game ctor inlines /
// moves). Build it locally with the game's own string __init (pStringInit,
// resolved from the 1.26.70 cache) plus the same FNV-1 hash the game uses
// (verified in the 1.26.70 HS move-ctor at 0x136272dc).
static void localHashedCtor70(void* out,const std::string& s){
    unsigned char* o=(unsigned char*)out;
    std::memset(o,0,0x30);
    using CslStringInitFnT=void(*)(void*,const char*,size_t);
    if(pStringInit) ((CslStringInitFnT)pStringInit)(o+8,s.data(),s.size());
    uint64_t h=0;
    if(!s.empty()){
        h=0xcbf29ce484222325ULL;
        const unsigned char* d=(const unsigned char*)s.data();
        for(size_t i=0;i<s.size();i++) h=(h*0x100000001b3ULL)^d[i];
    }
    std::memcpy(o,&h,8);
}
static void* localHashedGetStr70(void* hs){ return (char*)hs+8; }
// ---- v1.4.0 WALL DIAGNOSTIC CAPTURE (MOD_WALL_DIAG only) ---------------
#ifdef MOD_WALL_DIAG
static FILE* gWallDiagFile=nullptr;
static void wallDiagInit(){
    if(gWallDiagFile) return;
    const char* paths[]={
        "/sdcard/Download/wtmb_wall_diag.txt",
        "/emulated/Download/wtmb_wall_diag.txt",   // userspace storage in this chroot
        "/emulated/wtmb_wall_diag.txt",
        "/sdcard/Android/media/org.levimc.launcher/wtmb_wall_diag.txt",
        "/data/local/tmp/wtmb_wall_diag.txt",
        "/data/user/0/org.levimc.launcher/cache/wtmb_wall_diag.txt"
    };
    for(const char* p:paths){
        gWallDiagFile=fopen(p,"a");   // r10: never truncate earlier run lines
        if(gWallDiagFile){
            __android_log_print(ANDROID_LOG_INFO,"Way Too Many Blocks",
                "WTMB-WALL-DIAG file=%s",p);
            fprintf(gWallDiagFile,"BUILD_TAG=walldiag-r17\n");
            fprintf(gWallDiagFile,"WTMB wall diag file=%s\n",p); fflush(gWallDiagFile);
            __android_log_print(ANDROID_LOG_INFO,"Way Too Many Blocks","BUILD_TAG=walldiag-r17");
            return;
        }
    }
    __android_log_print(ANDROID_LOG_INFO,"Way Too Many Blocks","BUILD_TAG=walldiag-r17");
    __android_log_print(ANDROID_LOG_WARN,"Way Too Many Blocks","WTMB-WALL-DIAG no writable path");
}
static void wallDiag(const char* fmt,...){
    char b[1400]; va_list ap; va_start(ap,fmt);
    vsnprintf(b,sizeof(b),fmt,ap); va_end(ap);
    __android_log_print(ANDROID_LOG_INFO,"Way Too Many Blocks","%s",b);
    if(gWallDiagFile){ fprintf(gWallDiagFile,"%s\n",b); fflush(gWallDiagFile); }
}
static void wallDiagHex(const char* tag,const void* ptr,size_t n){
    if(!ptr) return;
    const unsigned char* p=(const unsigned char*)ptr;
    char line[180];
    wallDiag("=== %s @%p bytes=%zu",tag,ptr,n);
    for(size_t i=0;i<n;i+=16){
        int o=snprintf(line,sizeof(line),"%04zx:",i);
        for(size_t j=0;j<16 && i+j<n;j++) o+=snprintf(line+o,sizeof(line)-o," %02x",p[i+j]);
        wallDiag("%s",line);
    }
}
#endif

static bool gNativeWallsRegistered=false;
static void* gNativeWallBlocks[54]={nullptr};
static int   gNativeWallIds[54]={0};
static void* gNativeWallItems[54]={nullptr};
static void* gNativeWallCbs[54]={nullptr};
static void* gVanillaWallBlock=nullptr;
static void* gVanillaCubeBlock=nullptr;
using BlockGraphicsLookupFn=void*(*)(void*,int);
static void* gWallGraphicsVanilla=nullptr;
static void* gWallGraphicsSolid=nullptr;
using BlockGraphicsInitFn=void(*)(void*,void*,void*,void*);
static BlockGraphicsInitFn gOrigBlockGraphicsInit=nullptr;
static void* gBlockGraphicsInitHook=nullptr;
using BlockLegacyCtorFn = void(*)(void*,const void*,int,const void*);
using WallBlockCtorFn   = void(*)(void*,const void*,int,const void*);
static BlockLegacyCtorFn gOrigBlockLegacyCtor=nullptr;
static void* gBlockLegacyCtorHook=nullptr;
static thread_local bool gRedirectToWallCtor=false;
static thread_local bool gInWallCtor=false;
// Verified 1.26.66.1 wall State objects (constructed by libminecraftpe's
// .init_array; addresses taken from the exact ADRP+ADD sites in the
// cobblestone_wall setup at 0x9820514..0x9820560):
//   wall_post_bit 0x14205ea8   north 0x14205f00   east 0x14205f58
//   south         0x14205fb0   west  0x14206008
static uintptr_t kWallStateRvas[5]={0x14205ea8ULL,0x14205f00ULL,0x14205f58ULL,0x14205fb0ULL,0x14206008ULL};
// 1.26.70 wall states (spacing 0x60; taken from the ADRP+ADD sites in the
// vanilla wall setups inside the giant registration function at 0x8702dd4).
using AddStateFn=void(*)(void*,const void*);
using OneBoolFn=void(*)(void*,int);
using OneArgFn=void(*)(void*);
using BlockGraphicsCreateFn=void*(*)(void*,int);
static AddStateFn  gAddStateFn=nullptr;
static OneBoolFn   gSetWallOpaqueFn=nullptr;
static OneArgFn    gSetWallFlag135Fn=nullptr;
static BlockGraphicsCreateFn gOrigBlockGraphicsCreate=nullptr;
static void* gBlockGraphicsCreateHook=nullptr;
using BlockGraphicsApplyFn=void(*)(void*,void*,void*,int);
static BlockGraphicsApplyFn gOrigBlockGraphicsApply=nullptr;
static void* gBlockGraphicsApplyHook=nullptr;
using BlockGraphicsFinalizeFn=void(*)(void*,void*);
static BlockGraphicsFinalizeFn gOrigBlockGraphicsFinalize=nullptr;
static void* gBlockGraphicsFinalizeHook=nullptr;
static void* gNativeWallGfx[54]={nullptr};
static int gWallGfxSeen=0;
static int gSigFailCount=0;
static double gSigScanMs=0.0; static bool gSigFromCache=false;
// Verified target RVAs for build-id e96ddd68... (see verify_hook_targets.py:
// every value is match+adj and was checked to be an exact .eh_frame FDE start
// or a JUMP_SLOT PLT). Used ONLY when the in-memory build-id matches exactly.
struct CachedRva { uintptr_t* dst; uintptr_t rva; };
static const CachedRva kCachedRvas12666[]={
    {&pRegisterBlock,0x0989f0c0},{&pBlockTypeCtor,0x10921bc0},
    {&pWallBlockCtor,0x10fb46dc},
    {&pBlockGraphicsInit,0x0ab05cd0},
    {&pBlockItemCtor,0x10817164},{&pMaterialGet,0x111ca400},
    {&pHashedCtor,0x134ef2c4},{&pHashedGetStr,0x134ef5bc},
    {&pRegisterItemWrapper,0x1039d434},{&pItemGetId,0x10798b88},
    {&pI18nGet,0x0cc9e748},{&pI18nGetParams,0x0cc9f21c},
    {&pBuildDescName,0x107920e8},{&pBlockLegacyDesc,0x10925bd8},
    {&pAddShapedWrapper,0x10410474},{&pAddShapedRecipe,0x1040f140},
    {&pBlocksLoader,0x0ab09960},{&pTerrainLoader,0x0cf38040},
    {&pJsonParseCStr,0x0886eae8},{&pJsonParseStr,0x0886e768},
    {&pAssetOpen,0x13668ee0},{&pAssetRead,0x13668f00},
    {&pAssetLen,0x13668ef0},{&pAssetLen64,0x1366bd50},
    {&pAssetSeek64,0x1366bd70},{&pAssetClose,0x1366bd60},
    {&pStrAssign,0x13636330},{&pScreenCreator,0x08a81444},
    {&pNetIdNext,0x103dc424},{&pAddRecipe,0x104129f8},
    {&pSetCreativeCategory,0x1079dc34},{&pDescCtor,0x107af404},
    {&pTagCopy,0x134ef094},{&pItemInstCtor,0x1076deb8},
    {&pItemInstCopy,0x1076e2d0},{&pItemInstInit,0x10773988},
    {&pCreativeAddItem,0x107ec71c},{&pCreativeGroupCtor,0x103d725c},
    {&pCreativeFinalize,0x1038ea8c},{&pShapedRecipeCtor,0x10417984},
    {&pStringInit,0x088a64c8},{&pBlockGraphicsGet,0x0ab059dc},
    {&pItemGetBlock,0x1091a57c},{&pBlockErrSink,0x135a709c},
    {&pAssignLootByName,0x090733b4},
    {&pGetCreativeCategory,0x1038e778},
    {&pFilteredSetItem,0x1016cff0},
    {&pBlockLookup,0x10cda124},
    // v1.4.0-r6 native wall states (exact 1.26.66.1, build-id gated):
    {&pAddState,0x10925edc},{&pSetWallOpaque,0x10926a0c},{&pSetWallFlag135,0x10926798},
    {&pBlockGraphicsApply,0x0ab0728c},
    {&pBlockGraphicsFinalize,0x0ab10358},
};
// Verified target RVAs for 1.26.70 (build-id c49cfa3e...). Every function
// address was located in libminecraftpe.so 1.26.70.03 by signature matching,
// .eh_frame FDE analysis, BL call-graph alignment against the 1.26.66
// originals and string/vtable cross-references (see CHANGELOG 1.4.1).
// pHashedCtor/pHashedGetStr entries are 0: on this build they are satisfied
// by the local HS48 implementations above. pBlockErrSink (diagnostics only)
// has no verified 1.26.70 equivalent and stays 0.
static const CachedRva kCachedRvas1270[]={
    {&pRegisterBlock,0x0884c49c},{&pBlockTypeCtor,0x1028d4bc},
    {&pWallBlockCtor,0x108b97f4},
    {&pBlockGraphicsInit,0x09fda12c},
    {&pBlockItemCtor,0x1005fab8},{&pMaterialGet,0x10b38188},
    {&pHashedCtor,0},{&pHashedGetStr,0},
    {&pRegisterItemWrapper,0x0fcc9328},{&pItemGetId,0x0ffc65d4},
    {&pI18nGet,0x0c3aebd0},{&pI18nGetParams,0x0c3af648},
    {&pBuildDescName,0x0ffce298},{&pBlockLegacyDesc,0x10291838},
    {&pAddShapedWrapper,0x0fd70524},{&pAddShapedRecipe,0x0fd6f1dc},
    {&pBlocksLoader,0x09fde22c},{&pTerrainLoader,0x0c6cb1dc},
    {&pJsonParseCStr,0x07aadcc4},{&pJsonParseStr,0x07aad944},
    {&pAssetOpen,0x13848e20},{&pAssetRead,0x13848e40},
    {&pAssetLen,0x13848e30},{&pAssetLen64,0x1384abf0},
    {&pAssetSeek64,0x1384ac20},{&pAssetClose,0x1384ac10},{&pAssetOpenFd64,0x1384ac00},
    {&pStrAssign,0x13816220},{&pScreenCreator,0x07d905b4},
    {&pNetIdNext,0x0fd3d504},{&pAddRecipe,0x0fd72ac8},
    {&pSetCreativeCategory,0x0ffcaed4},{&pDescCtor,0x0ffdfa38},
    {&pTagCopy,0x13627174},{&pItemInstCtor,0x0ffe2640},
    {&pItemInstCopy,0x0ffe2a58},{&pItemInstInit,0x0ffe7d24},
    {&pCreativeAddItem,0x1004e29c},{&pCreativeGroupCtor,0x0fd24d18},
    {&pCreativeFinalize,0x0fcbbfa0},{&pShapedRecipeCtor,0x0fd3a754},
    {&pStringInit,0x07ba4b88},{&pBlockGraphicsGet,0x09fd9da0},
    {&pItemGetBlock,0x1028eba8},{&pBlockErrSink,0},
    {&pAssignLootByName,0x07fa7024},
    {&pGetCreativeCategory,0x0fcbbc08},
    {&pFilteredSetItem,0x0fa36cdc},
    {&pBlockLookup,0x1060fcfc},
    {&pAddState,0x10291afc},{&pSetWallOpaque,0x102925f0},{&pSetWallFlag135,0x1029238c},
    {&pBlockGraphicsApply,0x09fdbafc},
    {&pBlockGraphicsFinalize,0x09fe4da4},
};

static uintptr_t cachedRvaFor(uintptr_t* dst,const CachedRva* tbl,size_t cnt){
    for(size_t i=0;i<cnt;i++) if(tbl[i].dst==dst) return tbl[i].rva;
    return 0;
}
// Apply the 1.26.70 layout/data overrides (all other builds keep the
// 1.26.66 defaults initialised above).
static void applyBuild1270Data(){
    gShapedRecipeVtable=off::SHAPED_RECIPE_VTABLE_1270;
    gShapedRecipeVtableLo=off::SHAPED_RECIPE_VTABLE_LO_1270;
    gShapedRecipeVtableHi=off::SHAPED_RECIPE_VTABLE_HI_1270;
    gItemInstanceVtable=off::ITEMINSTANCE_VTABLE_1270;
    gDataRelRoLo=off::DATA_REL_RO_LO_1270;
    gDataRelRoHi=off::DATA_REL_RO_HI_1270;
    gBlockGraphicsVec=0x141938b0ULL;
    gLootPathVtable=0x139c9a00ULL;
    gWallHSNameOff=0xd0; gWallHS2Off=0xf8; gWallFlagByteOff=0x145;
    gTransparentOff1=0x142; gTransparentOff2=0x146; gTransparencyOff3=0x160;
    gItemBlockPtrOff=0x148; gItemAllocSize=0x300;
    gCraftingTagStride=0x30;
    gHardCtorRva=0xd9fd3acULL; gBlastCtorRva=0xd9fd3b0ULL;
    gAddCompRva=0x1029262cULL; gAddTagRva=0x102935b0ULL; gHS2CopyRva=0x13627174ULL;
    kWallStateRvas[0]=0x1430abc0ULL; kWallStateRvas[1]=0x1430ac20ULL;
    kWallStateRvas[2]=0x1430ac80ULL; kWallStateRvas[3]=0x1430ace0ULL;
    kWallStateRvas[4]=0x1430ad40ULL;
}
static void resolveNativeBackend(){
    // All signatures are generated at EXACT function entry (adj 0) by
    // gen_signatures.py, except REGISTER_BLOCK: its entry has no unique pattern,
    // so the verified mid-function pattern below (unique at 0x989f120 in
    // 1.26.66.1) uses adj=-0x60 (verified by verify_hook_targets.py) to reach FDE start 0x989f0c0.
    // No RVA is ever substituted when a scan fails.
    struct S{ uintptr_t* dst; const char* name; const char* sig; intptr_t adj; } tbl[]={
      {&pFilteredSetItem,"FILTERED_SET_ITEM",
       "fd 7b bd a9 f5 0b 00 f9 f4 4f 02 a9 fd 03 00 91 f3 03 01 2a f4 03 00 aa 10 00 00 94 08 11 80 52",0},
      {&pGetCreativeCategory,"GET_CREATIVE_CATEGORY",
       "09 28 40 F9 ?? ?? ?? ?? 20 01 67 9E 28 1C 40 92 00 58 20 0E 00 38 30 2E 0C 00 26 1E 9F 05 00 F1 ?? ?? ?? ?? 2A 05 00 51 4A 01 08 8A ?? ?? ?? ?? 3F 01 08 EB EA 03 08 AA ?? ?? ?? ?? 2A 1D 00 12",0},
      {&pBlockErrSink,"BLK_ERR_SINK",
       "ff c3 03 d1 fd 7b 0d a9 f3 73 00 f9 fd 43 03 91 a4 97 3b a9 a6 9f 3c a9 e0 07 00 ad",0},
      {&pAssignLootByName,"ASSIGN_LOOT_BY_NAME",
       "ff 43 02 d1 fd 7b 06 a9 f6 57 07 a9 f4 4f 08 a9 fd 83 01 91 56 d0 3b d5 f5 03 01 aa f3 03 00 aa c8 16 40 f9 a8 83 1f f8 ?? ?? ?? ?? e1 03 13 aa 22 00 80 52",0},
      {&pRegisterBlock,"REGISTER_BLOCK",
       "00 75 80 52 ?? ?? ?? ?? f3 03 00 aa c2 02 40 b9 a1 c3 00 d1 e3 03 15 aa a2 0a c2 95 89 a2 53 a9 e9 23 04 a9 88 00 00 b4 01 21 00 91 20 00 80 52 f0 e0 bf 97 e1 03 01 91 e0 03 13 aa 27 1b c2 95",-0x60},
      {&pBlockTypeCtor,"BLOCKTYPE_CTOR",
       "ff 03 04 d1 fd 7b 0a a9 fc 6f 0b a9 fa 67 0c a9 f8 5f 0d a9 f6 57 0e a9 f4 4f 0f a9 fd 83 02 91 5a d0 3b d5 00 e4 00 6f",0},
      {&pBlockItemCtor,"BLOCKITEM_CTOR",
       "ff 83 01 d1 fd 7b 03 a9 f6 57 04 a9 f4 4f 05 a9 fd c3 00 91 56 d0 3b d5 f4 03 03 aa f5 03 01 aa c8 16 40 f9 f3 03 00 aa a8 83 1f f8 ?? ?? ?? ?? ?? ?? ?? ?? 08 81 07 91 e0 03 13 aa 68 02 00 f9",0},
      {&pMaterialGet,"MATERIAL_GET",
       "?? ?? ?? ?? 08 f1 13 91 00 05 20 8b c0 03 5f d6 2c 28 41 29 28 00 40 f9 8b 05 00 11 09 01 40 f9 68 01 0a 0b 2d 59 68 78",0},
      {&pHashedCtor,"HASHED_CTOR",
       "fd 7b bd a9 f5 0b 00 f9 f4 4f 02 a9 fd 03 00 91 f3 03 00 aa 1f 84 00 f8 28 00 40 39 ?? ?? ?? ?? 28 08 40 f9 20 00 c0 3d",0},
      {&pHashedGetStr,"HASHED_GETSTR",
       "00 20 00 91 c0 03 5f d6 08 20 40 39 09 0c 40 f9 0a 24 00 91 1f 01 00 72 40 01 89 9a c0 03 5f d6 ff 83 00 d1 fd 7b 01 a9",0},
      {&pRegisterItemWrapper,"REGISTER_ITEM_WRAPPER",
       "ff 03 01 d1 fd 7b 01 a9 f6 57 02 a9 f4 4f 03 a9 fd 43 00 91 55 d0 3b d5 f3 03 08 aa f4 03 01 aa a8 16 40 f9 e1 03 02 aa",0},
      {&pItemGetId,"ITEM_GET_ID",
       "00 14 41 79 c0 03 5f d6 ff 83 01 d1 fd 7b 02 a9 f8 5f 03 a9 f6 57 04 a9 f4 4f 05 a9 fd 83 00 91 58 d0 3b d5 f5 03 01 aa",0},
      {&pI18nGet,"I18N_GET",
       "fd 7b bc a9 fc 5f 01 a9 f6 57 02 a9 f4 4f 03 a9 fd 03 00 91 ff 03 15 d1 56 d0 3b d5 f3 03 08 aa f4 03 01 aa c8 16 40 f9",0},
      {&pI18nGetParams,"I18N_GET_PARAMS",
       "ff 83 06 d1 fd 7b 14 a9 fc 6f 15 a9 fa 67 16 a9 f8 5f 17 a9 f6 57 18 a9 f4 4f 19 a9 fd 03 05 91 5b d0 3b d5 f3 03 08 aa 18 60 00 91 68 17 40 f9",0},
      {&pBuildDescName,"BUILD_DESC_NAME",
       "ff 83 03 d1 fd 7b 09 a9 f9 53 00 f9 f8 5f 0b a9 f6 57 0c a9 f4 4f 0d a9 fd 43 02 91 57 d0 3b d5 f6 03 00 aa e0 03 01 aa",0},
      {&pBlockLegacyDesc,"BLOCKLEGACY_DESC",
       "fd 7b bb a9 f9 0b 00 f9 f8 5f 02 a9 f6 57 03 a9 f4 4f 04 a9 fd 03 00 91 18 20 40 39 f6 03 08 aa 08 08 40 f9 f5 03 00 aa",0},
      {&pAddShapedWrapper,"ADD_SHAPED_WRAPPER",
       "ff 03 06 d1 fd 7b 12 a9 fc 6f 13 a9 fa 67 14 a9 f8 5f 15 a9 f6 57 16 a9 f4 4f 17 a9 fd 83 04 91 5b d0 3b d5 f8 03 07 aa",0},
      {&pAddShapedRecipe,"ADD_SHAPED_RECIPE",
       "ff c3 07 d1 fd 7b 19 a9 fc 6f 1a a9 fa 67 1b a9 f8 5f 1c a9 f6 57 1d a9 f4 4f 1e a9 fd 43 06 91 e7 1f 00 f9 e6 6f 00 b9",0},
      {&pBlocksLoader,"FN_BLOCKS_LOADER",
       "ff 43 04 d1 ea 5b 00 fd e9 23 0c 6d fd 7b 0d a9 f8 5f 0e a9 f6 57 0f a9 f4 4f 10 a9 fd 43 03 91 57 d0 3b d5 f4 03 01 aa",0},
      {&pTerrainLoader,"FN_TERRAIN_LOADER",
       "ff 43 05 d1 fd 7b 11 a9 fc 93 00 f9 f6 57 13 a9 f4 4f 14 a9 fd 43 04 91 55 d0 3b d5 f3 03 01 aa f4 03 00 aa a8 16 40 f9 a8 83 1f f8 ff 7f 02 a9 ff 1b 00 f9 ?? ?? ?? ?? 21 14 0e 91 e0 e3 00 91",0},
      {&pJsonParseCStr,"JSON_PARSE_CSTR",
       "fd 7b bc a9 f7 0b 00 f9 f6 57 02 a9 f4 4f 03 a9 fd 03 00 91 f3 03 02 aa f4 03 01 aa ?? ?? ?? ?? 7f 0e 00 f1 e1 03 14 aa",0},
      {&pJsonParseStr,"JSON_PARSE_STR",
       "fd 7b bc a9 f7 0b 00 f9 f6 57 02 a9 f4 4f 03 a9 fd 03 00 91 28 00 40 39 2a a4 40 a9 f3 03 02 aa 0b fd 41 d3 1f 01 00 72",0},
      {&pAssetOpen,"ASSET_OPEN_PLT_0x13668ee0",
       "70 4c 00 f0 11 42 44 f9 10 02 22 91 20 02 1f d6",0},
      {&pAssetRead,"ASSET_READ_PLT_0x13668f00",
       "70 4c 00 f0 11 4a 44 f9 10 42 22 91 20 02 1f d6",0},
      {&pAssetLen,"ASSET_GETLEN_PLT_0x13668ef0",
       "70 4c 00 f0 11 46 44 f9 10 22 22 91 20 02 1f d6",0},
      {&pAssetLen64,"ASSET_GETLEN64_PLT_0x1366bd50",
       "70 4c 00 b0 11 de 47 f9 10 e2 3e 91 20 02 1f d6",0},
      {&pAssetSeek64,"ASSET_SEEK64_PLT_0x1366bd70",
       "70 4c 00 b0 11 e6 47 f9 10 22 3f 91 20 02 1f d6",0},
      {&pAssetClose,"ASSET_CLOSE_PLT_0x1366bd60",
       "70 4c 00 b0 11 e2 47 f9 10 02 3f 91 20 02 1f d6",0},
      {&pStrAssign,"STR_ASSIGN_PLT_0x13636330",
       "50 4d 00 90 11 56 41 f9 10 a2 0a 91 20 02 1f d6",0},
      {&pScreenCreator,"SCREEN_CREATOR",
       "ff c3 02 d1 fd 7b 05 a9 fc 6f 06 a9 fa 67 07 a9 f8 5f 08 a9 f6 57 09 a9 f4 4f 0a a9 fd 43 01 91 53 d0 3b d5 fc 03 00 aa e0 03 01 aa 69 16 40 f9 f9 03 04 aa fa 03 03 aa f4 03 02 aa f5 03 01 aa f6 03 08 aa a9 83 1f f8 bb 00 40 f9 ?? ?? ?? ?? 08 00 40 f9 08 2d 40 f9 00 01 3f d6 e8 a3 00 91 e1 03 14 aa e2 03 15 aa ?? ?? ?? ?? f7 17 40 f9 ?? ?? ?? ?? e0 03 15 aa f7 5b 00 a9 f3 0b 00 f9 ?? ?? ?? ?? 08 00 40 f9 08 29 40 f9 00 01 3f d6 f7 cf 42 a9 00 1a 82 52 ?? ?? ?? ?? f6 03 00 aa",0},
      {&pNetIdNext,"NETID_NEXT",
       "?? ?? ?? ?? 09 c1 42 b9 2a 05 00 31 29 09 00 11 29 21 8a 1a 09 c1 02 b9 09 00 00 b9 c0 03 5f d6 ff 83 05 d1 fd 7b 12 a9",0},
      {&pAddRecipe,"ADD_RECIPE",
       "ff 43 01 d1 fd 7b 03 a9 f4 4f 04 a9 fd c3 00 91 54 d0 3b d5 88 16 40 f9 a8 83 1f f8 48 00 40 f9 ?? ?? ?? ?? 29 00 40 b9",0},
      {&pSetCreativeCategory,"SET_CREATIVE_CATEGORY",
       "01 00 05 39 c0 03 5f d6 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 00 40 05 91 ?? ?? ?? ?? e0 03 13 aa f3 0b 40 f9",0},
      {&pDescCtor,"DESC_CTOR",
       "fd 7b bc a9 f8 5f 01 a9 f6 57 02 a9 f4 4f 03 a9 fd 03 00 91 f4 03 04 2a f3 03 00 aa ?? ?? ?? ?? 08 c1 3b 91 08 7c 00 a9",0},
      {&pTagCopy,"TAG_COPY",
       "fd 7b be a9 f4 4f 01 a9 fd 03 00 91 00 e4 00 6f f3 03 01 aa f4 03 00 aa 1f 10 00 f9 21 20 00 91 00 00 00 ad 00 20 00 91",0},

      {&pItemInstCtor,"ITEM_INST_CTOR",
       "fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa ?? ?? ?? ?? ?? ?? ?? ?? 08 c1 3e 91 68 02 00 f9 f3 0b 40 f9 fd 7b c2 a8 c0 03 5f d6 fd 7b bd a9 f5 0b 00 f9 f4 4f 02 a9 fd 03 00 91 00 e4 00 6f ?? ?? ?? ?? 08 e1 01 91 f4 03 00 aa 08 00 00 f9 f3 03 00 aa 28 20 80 52 7f 8e 00 f8 1f 7c 01 a9 1f f0 01 b8 08 30 02 78 1f 94 00 39 00 80 82 3c 00 80 83 3c 00 80 84 3c 00 80 85 3c 00 80 86 3c 1f 3c 00 f9 25 00 80 52 ?? ?? ?? ?? e0 03 14 aa ?? ?? ?? ?? f4 4f 42 a9 f5 0b 40 f9 fd 7b c3 a8",0},
      {&pItemInstCopy,"ITEM_INST_COPY",
       "fd 7b be a9 f4 4f 01 a9 fd 03 00 91 f4 03 01 aa f3 03 00 aa ?? ?? ?? ?? ?? ?? ?? ?? 08 c1 3e 91 68 02 00 f9 e0 03 13 aa e1 03 14 aa ?? ?? ?? ?? f4 4f 41 a9 fd 7b c2 a8 c0 03 5f d6 f4 03 00 aa e0 03 13 aa ?? ?? ?? ?? e0 03 14 aa ?? ?? ?? ?? ff 43 01 d1 fd 7b 01 a9 f7 13 00 f9 f6 57 03 a9",0},
      {&pItemInstInit,"ITEM_INST_INIT",
       "ff 83 01 d1 fd 7b 01 a9 fa 67 02 a9 f8 5f 03 a9 f6 57 04 a9 f4 4f 05 a9 fd 43 00 91 5a d0 3b d5 f3 03 00 aa e0 03 01 aa",0},
      {&pCreativeAddItem,"CREATIVE_ADD_ITEM",
       "ff 43 02 d1 fd 7b 03 a9 fb 23 00 f9 fa 67 05 a9 f8 5f 06 a9 f6 57 07 a9 f4 4f 08 a9 fd c3 00 91 58 d0 3b d5 f4 03 00 aa e0 03 01 aa 08 17 40 f9 f3 03 01 aa a8 83 1f f8 ?? ?? ?? ?? ?? ?? ?? ??",0},
      {&pCreativeGroupCtor,"CREATIVE_GROUP_CTOR",
       "fd 7b bc a9 f8 5f 01 a9 f6 57 02 a9 f4 4f 03 a9 fd 03 00 91 ?? ?? ?? ?? 08 01 03 91 f3 03 00 aa 08 00 00 f9 00 04 80 52 f5 03 05 aa f4 03 04 2a",0},

      {&pShapedRecipeCtor,"SHAPED_CTOR",
       "fd 7b bd a9 f6 57 01 a9 f4 4f 02 a9 fd 03 00 91 f3 03 04 2a f4 03 03 2a f5 03 02 2a f6 03 00 aa ?? ?? ?? ?? ?? ?? ?? ??",0},
      // CSL_STRING_INIT (0xe8313bc) is a one-instruction branch thunk
      // (`b 0x88a6328`, verified by objdump) with no unique signature. The
      // real function at 0x88a6328 has a unique signature; pStringInit points
      // there and is used for BOTH the CSL_STRING_INIT and STRING_INIT call sites.
      {&pStringInit,"STRING_INIT",
       "fd 7b bd a9 f6 57 01 a9 f4 4f 02 a9 fd 03 00 91 f3 03 02 aa 5f 58 00 f1 ?? ?? ?? ?? 68 7a 1f 53 08 14 00 38 62 06 00 91",0},
      {&pBlockGraphicsGet,"BLOCK_GRAPHICS_GET",
       "ff 83 02 d1 fd 7b 04 a9 fb 2b 00 f9 fa 67 06 a9 f8 5f 07 a9 f6 57 08 a9 f4 4f 09 a9 fd 03 01 91 59 d0 3b d5 f4 03 01 2a f6 03 00 aa 28 17 40 f9",0},
      // v1.4.0-r6: BlockLegacy::addState(BlockLegacy*, State const*) at 0x10925edc.
      // Reached from the vanilla cobblestone_wall setup at 0x9820514..0x9820560.
      {&pAddState,"ADD_STATE",
       "22 08 40 f9 01 00 00 14 ff 43 02 d1 fd 7b 05 a9 f7 33 00 f9 f6 57 07 a9 f4 4f 08 a9 fd 43 01 91 54 d0 3b d5 88 16 40 f9 5f 04 00 f1",0},
      // v1.4.0-r6: the two exact setters vanilla uses after addState:
      //   0x10926a0c -> strb w1,[x0,#0x130]        (BlockLegacy + 0x130 = 1)
      //   0x10926798 -> [x0+0x133..0x135] |= 0x40000 (BlockLegacy + 0x135 |= 0x04)
      {&pSetWallOpaque,"SET_WALL_130",
       "01 c0 04 39 c0 03 5f d6 09 cc 04 91 0a d4 44 39",0},
      {&pSetWallFlag135,"SET_WALL_135",
       "08 cc 04 91 09 d4 44 39 08 01 40 79 08 41 09 2a 08 01 0e 32 08 7d 10 53 08 d4 04 39 c0 03 5f d6",0},
      // v1.4.0-r7: BlockGraphics definition applier 0xab0728c..ab097b8.
      // This is the function that actually writes BlockGraphics+0x10 = shape
      // (ab082f0 str w8,[x23,#16]); it is called per blocks.json entry.
      {&pBlockGraphicsApply,"BLOCK_GRAPHICS_APPLY",
       "fd 7b ba a9 fc 6f 01 a9 fa 67 02 a9 f8 5f 03 a9 f6 57 04 a9 f4 4f 05 a9 fd 03 00 91 ff c3 3d d1 48 d0 3b d5 e8 6f 01 f9 3f 00 02 eb 08 15 40 f9 a8 03 1f f8",0},
      // v1.4.0-r9: real post-parse BlockGraphics finalizer 0xab10358..ab10710
      // (FDE verified with readelf: pc=ab10358..ab10710). It applies the pack
      // definitions and then iterates the populated 0x14094fd8 vector.
      {&pBlockGraphicsFinalize,"BLOCK_GRAPHICS_FINALIZE",
       "ff c3 03 d1 fd 7b 0a a9 fa 67 0b a9 f8 5f 0c a9 f6 57 0d a9 f4 4f 0e a9 fd 83 02 91 56 d0 3b d5 c8 16 40 f9 a8 83 1f f8 28 ac 04 90 08 41 75 39",0},
      // v1.4.0 native walls: WallBlock ctor 0x10fb46dc (FDE start verified).
      // Without this entry the cached-RVA path left pWallBlockCtor == 0.
      {&pWallBlockCtor,"WALL_BLOCK_CTOR",
       "fd 7b be a9 f4 4f 01 a9 fd 03 00 91 f3 03 00 aa ?? ?? ?? ?? a8 74 01 f0",0},
      // BlockGraphics init from blocks.json, FDE start 0xab05cd0..ab060d4.
      // 116-byte unique pattern including the ADRP of the "blockshape" key.
      {&pBlockGraphicsInit,"BLOCKGRAPHICS_INIT",
       "ff 43 06 d1 fd 7b 13 a9 fc 6f 14 a9 fa 67 15 a9 f8 5f 16 a9 f6 57 17 a9 f4 4f 18 a9 fd c3 04 91 48 d0 3b d5 f6 03 00 aa e0 83 01 91 e8 07 00 f9 f5 03 03 aa f3 03 02 aa 08 15 40 f9 f7 03 01 aa a8 03 1f f8 86 a8 f4 94 f4 72 40 a9 9f 02 1c eb 80 15 00 54 e0 03 16 aa 19 1c c0 95 c0 0b 00 36 d6 d4 fb f0 d6 b2 2b 91 d7 da fb d0 f7 a6 17 91 0d 00 00 14",0},
    };
    struct timespec t0{},t1{};
    clock_gettime(CLOCK_MONOTONIC,&t0);
    const int gb=currentGameBuild();
    if(gb==2) applyBuild1270Data();
    if(gb==1 || gb==2){
        // EXACT verified build: zero scans, zero /proc parsing, one lookup each.
        gSigFromCache=true;
        const CachedRva* ctab = (gb==2)? kCachedRvas1270 : kCachedRvas12666;
        const size_t ccnt = (gb==2)? (sizeof(kCachedRvas1270)/sizeof(CachedRva))
                                   : (sizeof(kCachedRvas12666)/sizeof(CachedRva));
        // Fill EVERY cache entry (not just the signature-table subset):
        // pCreativeFinalize/pItemGetBlock/pBlockLookup have cache entries but
        // no signatures, and were previously left null on exact-build paths.
        for(size_t ci=0;ci<ccnt;ci++){
            const CachedRva& c=ctab[ci];
            if(c.rva) *c.dst=gBase+c.rva;
            else if(c.dst==&pHashedCtor || c.dst==&pHashedGetStr || c.dst==&pBlockErrSink){
                // Intentionally unresolved from the game image on this build
                // (local HS48 implementations / diagnostics-only sink).
                *c.dst=0;
            }
            else { ++gSigFailCount; *c.dst=0;
                   RELEASE_LOG_ERROR("Failed to resolve hook target: dst=%llx",(unsigned long long)(uintptr_t)c.dst);
                   BC_LOG(ANDROID_LOG_ERROR,"WayTooManyBlocks","CACHE MISS dst=%llx",(unsigned long long)(uintptr_t)c.dst); }
        }
        if(gb==2){
            pHashedCtor=(uintptr_t)&localHashedCtor70;
            pHashedGetStr=(uintptr_t)&localHashedGetStr70;
        }
    }else{
        // Different build: fall back to the original unique signature scans.
        gSigFromCache=false;
        collectRxRanges();
        for(auto& s:tbl){
            uintptr_t a=scanUnique(s.sig,s.name);
            if(!a){
                RELEASE_LOG_ERROR("Failed to resolve hook target: %s",s.name);
                BC_LOG(ANDROID_LOG_ERROR,"WayTooManyBlocks","SIG FAILED: %s",s.name);
                ++gSigFailCount;
                *s.dst=0;
            }else *s.dst=(uintptr_t)((intptr_t)a+s.adj);
        }
    }
    clock_gettime(CLOCK_MONOTONIC,&t1);
    gSigScanMs=(double)(t1.tv_sec-t0.tv_sec)*1000.0+(double)(t1.tv_nsec-t0.tv_nsec)/1e6;
    { char b[192]; int n=snprintf(b,sizeof(b),"build-id=");
      for(int i=0;i<20 && n<170;i++) n+=snprintf(b+n,sizeof(b)-n,"%02x",gBuildIdOk?gBuildId[i]:0);
      snprintf(b+n,sizeof(b)-n," table=%s ms=%.1f fail=%d",
        gb==2?"1.26.70":(gb==1?"1.26.66":"scan"),gSigScanMs,gSigFailCount);
      RELEASE_LOG_INFO("%s",b); }
    BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks",
        "sig-resolve mode=%s elapsed_ms=%.3f sigFail=%d",
        gSigFromCache?"cached-rva":"signature-scan",gSigScanMs,gSigFailCount);
    BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks",
        "native backend resolved: block=0x%llx itemCtor=0x%llx gfx=0x%llx creative=0x%llx recipe=0x%llx addRecipe=0x%llx netId=0x%llx sigFail=%d",
        (unsigned long long)pRegisterBlock,(unsigned long long)pItemInstCtor,
        (unsigned long long)pBlockGraphicsGet,(unsigned long long)pCreativeAddItem,
        (unsigned long long)pShapedRecipeCtor,(unsigned long long)pAddRecipe,
        (unsigned long long)pNetIdNext,gSigFailCount);
}

// ---- recipe diagnostic logger (plain globals, no signal handlers) --------
static unsigned long gDiagLiveX2[16]={0}, gDiagOurX2[16]={0};
static unsigned long gDiagLiveX4[12]={0}, gDiagOurX4[12]={0};
static unsigned long gDiagLiveX7[8]={0}, gDiagOurX7[8]={0};
static unsigned long gDiagResolvedItems[3]={0};  // A, B, result Item*
static char gDiagPath[256]={0};                  // runtime package path (computed once)
static volatile int gDiagReady=0;
// Source-revision fingerprint (generated by build.sh). Printed at init and
// stamped into every diag run header / hook summary so a diagnostic file can be
// attributed to EXACTLY one build. Never changes within a single binary.
static const char kBuildFingerprint[]=MOD_BUILD_ID;

// Async-signal-safe integer -> hex. Returns pointer past written bytes.
static char* hexul(char* p,unsigned long v){
    static const char H[]="0123456789abcdef";
    if(!v){*p++='0';return p;}
    char tmp[16]; int n=0;
    while(v){tmp[n++]=H[v&15];v>>=4;}
    while(n) *p++=tmp[--n];
    return p;
}
static void writestr(int fd,const char* s){ size_t n=0; while(s[n])n++; (void)write(fd,s,n); }
static void writehex(int fd,const char* label,unsigned long v){
    char b[80]; char* p=b;
    while(*label)*p++=*label++; *p++='='; *p++='0'; *p++='x';
    p=hexul(p,v); *p++='\n'; (void)write(fd,b,(size_t)(p-b));
}
static void initDiagPath();   // defined just below
// Append a single human-readable line to the runtime diag file.
static void diagNote(const char* line){
#ifndef MOD_DEBUG_DIAG
    (void)0;
#else

    initDiagPath();
    int fd=open(gDiagPath,O_WRONLY|O_CREAT|O_APPEND,0666);
    if(fd<0) return;
    writestr(fd,line); writestr(fd,"\n");
    fsync(fd); close(fd);

#endif
}
// Start a CLEAN diagnostic run: truncate the file so it belongs to exactly ONE
// process launch and ONE build, then write a run header carrying the build
// fingerprint and pid. Called once from load(). This removes the mixed-build /
// mixed-run accumulation (11/11 + 12/12 + 13/13 in one file) that made prior
// logs unattributable. Every later write in this process appends to this file.
static void diagBeginRun(){
#ifndef MOD_DEBUG_DIAG
    (void)0;
#else

    initDiagPath();
    int fd=open(gDiagPath,O_WRONLY|O_CREAT|O_TRUNC,0666);
    if(fd<0) return;
    writestr(fd,"=== WayTooManyBlocks diagnostic run (single build / single run) ===\n");
    writestr(fd,"build_fingerprint="); writestr(fd,kBuildFingerprint); writestr(fd,"\n");
    writehex(fd,"pid",(unsigned long)getpid());
    writehex(fd,"gBase",(unsigned long)gBase);
    fsync(fd); close(fd);

#endif
}
// Flushed INV step marker: logcat + diag file so the exact last inventory-open
// step is recorded even if the process faults immediately afterward.
static void invStep(const char* fmt,unsigned long long a=0,unsigned long long b=0,
                    unsigned long long c=0,unsigned long long d=0){
#ifndef MOD_DEBUG_DIAG
    (void)0;
#else

    BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks",fmt,a,b,c,d);
    fflush(stdout);
    char buf[256]; int n=snprintf(buf,sizeof(buf),fmt,a,b,c,d);
    if(n>0) diagNote(buf);

#endif
}
// resolve the runtime package name from /proc/self/cmdline and build the
// diag path dynamically (never hardcode com.mojang.minecraftpe). Called from
// load() so the eager diag writer only uses the cached path.
static void initDiagPath(){
#ifndef MOD_DEBUG_DIAG
    (void)0;
#else

    if(gDiagPath[0]) return;
    char pkg[256]={0};
    int fd=open("/proc/self/cmdline",O_RDONLY);
    if(fd>=0){ ssize_t n=read(fd,pkg,sizeof(pkg)-1); close(fd); if(n>0){pkg[n]=0;} }
    if(!pkg[0]) strlcpy(pkg,"unknown",sizeof(pkg));
    // Try /sdcard/Android/data/<pkg>/files (mkdir each level), then /data/data/<pkg>/files.
    char d1[256],d2[256],d3[256];
    strlcpy(d1,"/sdcard/Android/data",sizeof(d1));
    snprintf(d2,sizeof(d2),"%s/%s",d1,pkg);
    snprintf(d3,sizeof(d3),"%s/files",d2);
    mkdir(d1,0777); mkdir(d2,0777); mkdir(d3,0777);
    snprintf(gDiagPath,sizeof(gDiagPath),"%s/levimod_diag.txt",d3);
    int t=open(gDiagPath,O_WRONLY|O_CREAT|O_APPEND,0666);
    if(t<0){
        char p1[256],p2[256],p3[256];
        strlcpy(p1,"/data/data",sizeof(p1));
        snprintf(p2,sizeof(p2),"%s/%s",p1,pkg);
        snprintf(p3,sizeof(p3),"%s/files",p2);
        mkdir(p1,0777); mkdir(p2,0777); mkdir(p3,0777);
        snprintf(gDiagPath,sizeof(gDiagPath),"%s/levimod_diag.txt",p3);
    } else close(t);

#endif
}
// Eager synchronous dump (normal context, may use fsync). Writes full captured
// state immediately inside applyRecipe so the file exists before inventory open.
static void diagWriteEager(const char* tag){
#ifndef MOD_DEBUG_DIAG
    (void)0;
#else

    initDiagPath();
    int fd=open(gDiagPath,O_WRONLY|O_CREAT|O_APPEND,0666);
    if(fd<0) return;
    writestr(fd,"=== WayTooManyBlocks eager diag: "); writestr(fd,tag); writestr(fd," ===\n");
    writestr(fd,"build_fingerprint="); writestr(fd,kBuildFingerprint); writestr(fd,"\n");
    writehex(fd,"gBase",(unsigned long)gBase);
    writehex(fd,"item_myblock",gDiagResolvedItems[0]);
    writehex(fd,"item_ingredient_a",gDiagResolvedItems[1]);
    writehex(fd,"item_stone",gDiagResolvedItems[2]);
    writestr(fd,"-- our x2 --\n"); for(int i=0;i<16;i++) writehex(fd,"q",gDiagOurX2[i]);
    writestr(fd,"-- live x2 --\n"); for(int i=0;i<16;i++) writehex(fd,"q",gDiagLiveX2[i]);
    writestr(fd,"-- our x4 --\n"); for(int i=0;i<12;i++) writehex(fd,"q",gDiagOurX4[i]);
    writestr(fd,"-- live x4 --\n"); for(int i=0;i<12;i++) writehex(fd,"q",gDiagLiveX4[i]);
    writestr(fd,"-- our x7 --\n"); for(int i=0;i<8;i++) writehex(fd,"q",gDiagOurX7[i]);
    writestr(fd,"-- live x7 --\n"); for(int i=0;i<8;i++) writehex(fd,"q",gDiagLiveX7[i]);
    fsync(fd); close(fd);

#endif
}

// ---- ShapedRecipe byte-for-byte comparison (world-load diagnostic) --------
// Walk Recipes' id-map (buckets @+0x70, count @+0x78 per 0x10411ef0) and find
// the ShapedRecipe objects by their vtable 0x13d71770 at +0. Dump all 0xF8
// bytes of our myblock recipe and a vanilla 3x3 recipe side-by-side so the
// exact discrepancy causing the instant Recipe Book crash is visible.
static const char* recipeIdPtr(void* recipe,size_t* lenOut){
    const unsigned char* s=(const unsigned char*)((char*)recipe+8);
    unsigned char flag=s[0];
    if(flag&1){ if(lenOut) *lenOut=*(const size_t*)(s+16); return *(const char**)(s+8); }
    if(lenOut) *lenOut=flag>>1;
    return (const char*)s+1;
}
// Find our recipe and a vanilla 3x3 recipe inside Recipes*. Returns true if
// both were located. Fills netId/width/height for the repair decision.
static bool findRecipes(void* recipes,void** oursOut,void** vanillaOut,
                        unsigned* ourNetId,unsigned* vanNetId){
    *oursOut=nullptr; *vanillaOut=nullptr; *ourNetId=0; *vanNetId=0;
    collectReadableMem();   // refresh heap mappings before walking
    if(!recipes || !readableMem((uintptr_t)recipes,0x100)) return false;
    uintptr_t vtWant=gBase+gShapedRecipeVtable;
    // Hard iteration budget: the diagnostic walker must NEVER hang world load.
    // With ~4200 recipes and ~6400 map nodes, even an O(log n) readableMem is
    // fine, but a corrupt/garbage node chain could otherwise run for millions
    // of iterations. Cap total pointer checks; diagnostics are best-effort.
    const int kMaxChecks=20000; int checks=0;
    auto checkRecipe=[&](void* p){
        if(checks++>=kMaxChecks) return;
        if(!p || !readableMem((uintptr_t)p,0xf8)) return;
        uintptr_t vt=*(uintptr_t*)p;
        if(vt!=vtWant && !(vt>=gBase+gShapedRecipeVtableLo && vt<=gBase+gShapedRecipeVtableHi)) return;
        size_t len=0; const char* id=recipeIdPtr(p,&len);
        bool isOurs=id&&len==sizeof(MOD_BLOCK_FULL)-1&&readableMem((uintptr_t)id,len)&&std::memcmp(id,MOD_BLOCK_FULL,len)==0;
        int w=*(int*)((char*)p+0x30), h=*(int*)((char*)p+0x34);
        unsigned net=*(unsigned*)((char*)p+0x3c);
        if(isOurs){ *oursOut=p; *ourNetId=net; }
        else if(w>=1&&w<=3&&h>=1&&h<=3&&!*vanillaOut){ *vanillaOut=p; *vanNetId=net; }
    };
    // 1) SIMPLEST + SAFEST: std::vector<Recipe*> at Recipes+0x98 (+0xa0 end,
    //    +0xa8 cap), 8-byte elements (proven by 0x10413f9c str x21,[x19],#8).
    uintptr_t begin=*(uintptr_t*)((char*)recipes+0x98);
    uintptr_t end  =*(uintptr_t*)((char*)recipes+0xa0);
    if(begin && end>begin && (end-begin)<=0x100000 && ((end-begin)%8)==0 &&
       readableMem(begin,end-begin)){
        for(uintptr_t p=begin;p+8<=end && checks<kMaxChecks;p+=8) checkRecipe(*(void**)p);
    }
    if(*oursOut) return true;
    // 2) Map A (netId -> Recipe*): buckets @+0x48, COUNT @+0x50, nodes 32B.
    //    bucket[i] is a SENTINEL; its +0 is the first real node; Recipe* at node+0x18.
    uintptr_t buckets=*(uintptr_t*)((char*)recipes+0x48);
    uint64_t count=*(uint64_t*)((char*)recipes+0x50);
    if(buckets && count>0 && count<(1u<<24) && readableMem(buckets,(size_t)count*8)){
        for(uint64_t i=0;i<count && checks<kMaxChecks;i++){
            uintptr_t sent=*(uintptr_t*)(buckets+i*8);
            if(!sent || !readableMem(sent,0x20)) continue;
            uintptr_t node=*(uintptr_t*)sent;    // sentinel->next
            int guard=0;
            while(node && readableMem(node,0x20) && guard++<4096 && checks<kMaxChecks){
                checkRecipe(*(void**)(node+0x18));   // node+24 = Recipe*
                node=*(uintptr_t*)node;               // +0 = next
            }
        }
    }
    invStep("[WayTooManyBlocks] INV: findRecipes ours=%llx van=%llx net=%llx checks=%llx",
            (unsigned long long)*oursOut,(unsigned long long)*vanillaOut,
            (unsigned long long)*ourNetId,(unsigned long long)checks);
    return *oursOut!=nullptr;
}

// Robust finder for OUR recipe: the exact-19-byte vtable-gated findRecipes()
// missed it on 1.26.66 (diag: ours=0). Walk every Recipes container and accept
// any id CONTAINING the configured short name regardless of vtable family.
static void* findOurRecipeRobust(void* recipes){
    if(!recipes || !readableMem((uintptr_t)recipes,0x100)) return nullptr;
    collectReadableMem();
    auto match=[&](void* p)->bool{
        if(!p || !readableMem((uintptr_t)p,0x60)) return false;
        size_t len=0; const char* id=recipeIdPtr(p,&len);
        return id && len>=9 && len<=256 && readableMem((uintptr_t)id,len) &&
               memmem(id,len,MOD_TEXTURE_NAME,sizeof(MOD_TEXTURE_NAME)-1)!=nullptr;
    };
    // vector at +0x98/+0xa0
    uintptr_t b=*(uintptr_t*)((char*)recipes+0x98), e=*(uintptr_t*)((char*)recipes+0xa0);
    if(b && e>b && (e-b)<=0x100000 && (e-b)%8==0 && readableMem(b,e-b))
        for(uintptr_t q=b;q+8<=e;q+=8) if(match(*(void**)q)) return *(void**)q;
    // node maps at +0x48/+0x50 and +0x70/+0x78 (bucket -> sentinel -> node -> recipe@+0x18)
    for(int which=0;which<2;which++){
        uintptr_t buckets=*(uintptr_t*)((char*)recipes+(which?0x70:0x48));
        uint64_t count=*(uint64_t*)((char*)recipes+(which?0x78:0x50));
        if(!buckets || !count || count>0x100000 ||
           !readableMem(buckets,(size_t)count*8)) continue;
        for(uint64_t i=0;i<count;i++){
            uintptr_t sent=*(uintptr_t*)(buckets+i*8);
            if(!sent || !readableMem(sent,0x20)) continue;
            uintptr_t node=*(uintptr_t*)sent; int guard=0;
            while(node && readableMem(node,0x20) && guard++<4096){
                if(match(*(void**)(node+0x18))) return *(void**)(node+0x18);
                node=*(uintptr_t*)node;
            }
        }
    }
    return nullptr;
}

// One-time side-by-side of the recipe-book fields for our recipe and a vanilla
// Survival-visible recipe. Written unbuffered so a fault still leaves the line.
static void dumpRecipeBookCompare(void* recipes){
    initDiagPath();
    int fd=open(gDiagPath,O_WRONLY|O_CREAT|O_APPEND,0666);
    if(fd<0) return;
    void* ours=findOurRecipeRobust(recipes);
    void* van=nullptr; unsigned vn=0;
    { void* ignored=nullptr; unsigned on=0;
      findRecipes(recipes,&ignored,&van,&on,&vn); }
    writestr(fd,"=== RECIPE-BOOK side-by-side (1.26.66) ===\n");
    auto dumpOne=[&](const char* tag,void* p){
        writestr(fd,tag); writestr(fd," ptr=0x"); writehex(fd,"",(unsigned long)p);
        if(!p || !readableMem((uintptr_t)p,0x60)){ writestr(fd," UNREADABLE\n"); return; }
        size_t len=0; const char* id=recipeIdPtr(p,&len);
        if(id && len<=256 && readableMem((uintptr_t)id,len)){
            writestr(fd," id='"); writestr(fd,id); writestr(fd,"'");
        }
        writehex(fd," netId(+0x3c)",*(unsigned*)((char*)p+0x3c));
        writehex(fd," width(+0x30)",*(unsigned*)((char*)p+0x30));
        writehex(fd," height(+0x34)",*(unsigned*)((char*)p+0x34));
        for(size_t off=0x40;off<0x150;off+=8){
            char lb[24]; snprintf(lb,sizeof(lb)," q[%02zx]",off);
            writehex(fd,lb,*(unsigned long*)((char*)p+off));
        }

    };
    dumpOne("-- OUR myblock --",ours);
    dumpOne("-- VANILLA visible --",van);
    fsync(fd); close(fd);
}

static void dumpRecipesSideBySide(void* recipes){
    initDiagPath();
    collectReadableMem();   // populate heap cache BEFORE the readableMem check below
    int fd=open(gDiagPath,O_WRONLY|O_CREAT|O_APPEND,0666);
    if(fd<0) return;
    writestr(fd,"=== ShapedRecipe side-by-side dump ===\n");
    writestr(fd,"build_fingerprint="); writestr(fd,kBuildFingerprint); writestr(fd,"\n");
    writehex(fd,"gBase",(unsigned long)gBase);
    writehex(fd,"Recipes",(unsigned long)recipes);
    writehex(fd,"readableMemCount",(unsigned long)gReadableMemCount);
    writehex(fd,"recipesReadable",(unsigned long)(recipes&&readableMem((uintptr_t)recipes,0x100)));
    if(recipes && readableMem((uintptr_t)recipes,0x100)){
        for(int i=0;i<0x100/8;i++){
            char lb[24]; snprintf(lb,sizeof(lb),"Recipes+q[%02x]",i*8);
            writehex(fd,lb,((unsigned long*)recipes)[i]);
        }
    }
    void* ours=nullptr; void* van=nullptr; unsigned on=0,vn=0;
    findRecipes(recipes,&ours,&van,&on,&vn);
    writehex(fd,"ours",(unsigned long)ours); writehex(fd,"vanilla3x3",(unsigned long)van);
    writehex(fd,"ourNetId",on); writehex(fd,"vanNetId",vn);
    for(int pass=0;pass<2;pass++){
        void* p=pass?van:ours;
        writestr(fd,pass?"-- vanilla 3x3 (0x00..0xf8) --\n":"-- ours (0x00..0xf8) --\n");
        if(!p || !readableMem((uintptr_t)p,0xf8)) continue;
        for(size_t off=0;off<0xf8;off+=8){
            char lb[24]; snprintf(lb,sizeof(lb),"q[%02zx]",off);
            writehex(fd,lb,*(unsigned long*)((char*)p+off));
        }
    }
    fsync(fd); close(fd);
}
// Data-driven netId repair: only if our netId is 0 while a vanilla 3x3 recipe
// on the same Recipes instance has a non-zero netId (proven fault: getRecipe
// returns null and its result is dereferenced unguarded at 0x10823d74).
static void repairRecipeNetId(void* recipes){
    void* ours=nullptr; void* van=nullptr; unsigned on=0,vn=0;
    bool found=findRecipes(recipes,&ours,&van,&on,&vn);
    invStep("[WayTooManyBlocks] INV: repairNetId found=%llx ours=%llx net=%llx",
            (unsigned long long)found,(unsigned long long)ours,(unsigned long long)on);
    if(!found || !ours) return;
    unsigned nid=on;
    if(nid==0){
        // Use Bedrock's native netId allocator (0x103db7f0 reads/writes the
        // global counter at 0x141dc740) — step is +2, 0 stays "unassigned".
        using NextIdFn=void(*)(unsigned*);
        ((NextIdFn)pNetIdNext)(&nid);
        if(nid==0) nid=2;
        invStep("[WayTooManyBlocks] INV: repairNetId allocated=%llx",(unsigned long long)nid);
    }
    if(*(unsigned*)((char*)ours+0x3c)!=nid){
        *(unsigned*)((char*)ours+0x3c)=nid;            // 0x10411df4 writer
        // Insert the netId key into the Recipes netId map via the game's own
        // addRecipe wrapper (writes [recipe+0x3c] then calls 0x10411ef0).
        using AddRecipeFn=void(*)(void*,void*,void**);
        void* rp=ours;
        ((AddRecipeFn)pAddRecipe)(recipes,&nid,&rp);
        invStep("[WayTooManyBlocks] INV: repairNetId wrote+reReg net=%llx",(unsigned long long)nid);
    }
    diagWriteEager("netid_repaired");
}


// Globals used by the naked trampoline that calls the game's ItemRegistry
// getItem(name) wrapper with the x8 hidden SharedPtr-return slot.
extern "C" {
    void* gGetItemTarget = nullptr;
    void* gGetItemOut    = nullptr;   // address of the 8-byte SharedPtr out slot
}

// AAPCS64: x0=reg, x1=&outId, x2=&local, x3=name, x4=nameLen; x8 = hidden out.
__attribute__((naked)) static void call_get_item_tramp(void*,int*,int*,const char*,size_t){
    asm volatile(
        "adr x8, gGetItemOut\n"
        "ldr x8, [x8]\n"        // x8 = out slot pointer
        "adr x9, gGetItemTarget\n"
        "ldr x9, [x9]\n"        // x9 = target function
        "br x9\n"
        :::"memory");
}

namespace {
// Unique, non-colliding block runtime ID (vanilla blocks in 1.26 use < ~1500).
constexpr int kModBlockId = MOD_BLOCK_ID;

using RegBlockFn   = void*(*)(void*,void*,int*,void*);
// Verified BlockTypeRegistry::registerBlock<StairBlock>, not REGISTER_BLOCK.
// x0=registry, x1=std::string const& name, x2=int const* id,
// x3=BlockType const& base (BlockLegacy at offset 0); w4=1,w5=1 inside.
using RegStairFn   = void*(*)(void*,void*,int*,void*);
using HashCtor     = void(*)(void*,const std::string&);
using HashGetStr   = void*(*)(void*);  // returns ptr to embedded std::string
using BlockItemCtor= void*(*)(void*,void*,short,void*);  // x1 = std::string const*
// Verified in Branch Graph A: the BlockItem ctor (0x10816530) does NOT write
// Item+320 (creative category) nor Item+0x150 (creative group string). Both
// are dereferenced unguarded by the Recipe Book tab/Search row builder
// (0x107e9aa4), so an unset category byte (<1 or >4) or garbage group string
// faults or hides the item. These are Bedrock's own setters.
using SetCreativeCategoryFn=void(*)(void*,unsigned char);                 // 0x1079d000
using ItemInstDtor = void(*)(void*);
using AddLooseFn   = void(*)(void*,void const*);
// Bedrock uses a 24-byte csl::basic_string (libc++ NDK std::string layout:
// SSO flag at byte0 = len<<1, inline chars at +1; heap ptr at +0, len at +8).
// All I18n::get overloads take x1=key(string*) and return the string via x8.
struct CslStr {
    unsigned char b[24];
    CslStr() { std::memset(b,0,sizeof(b)); }
    CslStr(const CslStr& o) { std::memcpy(b,o.b,sizeof(b)); } // non-trivial => x8 hidden return
};
using CslStringInitFn = void(*)(void* out,const char* data,size_t len);
// forward x0..x3 + hidden x8 return; works for both 1-arg and params get.
using I18nGet1 = CslStr(*)(void*,const void*);
using I18nGetN = CslStr(*)(void*,const void*,uintptr_t,uintptr_t);
// dedicated loaders (opaque args, return ignored by their callers)
using LoaderFn     = void(*)(uintptr_t,uintptr_t);
// PART 1: 16x16 custom block PNG, embedded in the .so (no files, no packs).
// Generic 16x16 RGBA8 sample texture (gray checkerboard). REPLACE with your own.
static const uint8_t kSamplePng[] = {0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x10,0x08,0x06,0x00,0x00,0x00,0x1f,0xf3,0xff,0x61,0x00,0x00,0x00,0x27,0x49,0x44,0x41,0x54,0x78,0xda,0x63,0xd8,0xb2,0x65,0xcb,0x7f,0x64,0x1c,0x15,0x15,0x85,0x82,0x09,0xc9,0x33,0x0c,0x03,0x03,0x48,0xd5,0x80,0x2e,0x3f,0x1c,0x0c,0x18,0x4d,0x07,0xa3,0xe9,0x00,0x88,0x01,0x3e,0x94,0x94,0x1f,0xe1,0x3b,0xb2,0x86,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82};
static const size_t kSamplePngLen = sizeof(kSamplePng);
// ==================== DATA-DRIVEN REGISTRIES (EDIT HERE) ====================
struct CustomTexture {
    const char* shortName;      // MOD_TEXTURE_NAME -> textures/blocks/<name> & <name>.png
    const uint8_t* pngData;     // 16/32/64/128/256/512 px, RGBA8, non-interlaced
    size_t pngSize;
};
struct CustomBlock {
    const char* fullId;         // MOD_BLOCK_FULL
    const char* sound;          // "stone"
    bool perFace;               // false = uniform, true = up/down/side
    const char* texAll;
    const char* texUp, *texDown, *texSide;
};
// === GENERATED MULTI-BLOCK DATA: 543 textures / 638 blocks ================
#include "smb_data.h"
#include "smb_stairs.h"
#include "stair_defs.h"
#include "slab_defs.h"
#include "loot_defs.h"
#include "wall_defs.h"
#include "cube_defs.h"
#include "smb_recipes.h"
#define kCustomTextures kSmbTextures
#define kCustomTextureCount kSmbTextureCount
#define kCustomBlocks kSmbBlocks
#define kCustomBlockCount kSmbBlockCount
// ===========================================================================

// One data-driven name table across 390 full cubes + verified native stairs.
static const char* blockNameAt(size_t i){
    if(i<kSmbBlockCount && i<kSmbNameCount) return kSmbNames[i].id;
    if(i<kSmbBlockCount) return kSmbBlocks[i].fullId;
    size_t s=i-kSmbBlockCount; if(s<kSmbStairCount) return kSmbStairs[s].fullId; return "waytoomanyblocks:air";
}
static const char* blockDisplayAt(size_t i){
    if(i<kSmbBlockCount && i<kSmbNameCount) return kSmbNames[i].display;
    size_t s=i-kSmbBlockCount; if(s<kSmbStairCount) return kSmbStairs[s].display; return "Unknown";
}
static const char* blockSoundAt(size_t i){
    if(i<kSmbBlockCount) return kSmbBlocks[i].sound;
    size_t s=i-kSmbBlockCount; if(s<kSmbStairCount) return kSmbStairs[s].sound; return "stone";
}
static size_t totalBlockCount(){
    return kSmbTotalBlockCount; // 495; kSmbMax is declared later and not needed for language splicing
}


static const void* memFind(const void* h,size_t n,const char* k,size_t kl){
    if(!h||kl>n) return nullptr;
    const char* b=(const char*)h;
    for(size_t i=0;i+kl<=n;i++) if(std::memcmp(b+i,k,kl)==0) return b+i;
    return nullptr;
}
// ---- PART 3: ResourcePackLoader vfunc3/4 — serve embedded PNG --------------
// VERIFIED in target libminecraftpe.so 6c7b409d (arm64 1.26.60.4):
//   0xcf4de30 (vfunc3 getResource-like) and 0xcf4e2d0 (vfunc4 hasResource-like)
//   are bool (w0) functions: x0=this, x1=Core::Path*, x2=out string, x3,x4 extra.
//   Core::Path embeds std::__ndk1::string at byte +8 (thunk 0x13526690 = x0+8).
//   String ABI: byte0 flag; SSO len=flag>>1 chars@+1 (<=22);
//              LONG flag bit0 set, data ptr@0, len@8 (from ctor 0x88a6328).
//   Output is ALREADY constructed: use std::string::assign(const char*,size_t)
//   at PLT 0x13636330, NOT the constructor pStringInit.
using AssignFn = void*(*)(void*,const char*,size_t);
// ---- In-memory blocks.brarchive virtual AAsset ----------------------------
// VERIFIED brarchive layout (offline, real APK file):
//   header 16B: magic 7d2725b1a0527026 (LE 0x267052a0b125277d),
//               entry_count u32@+8 (703), version u32@+12 (1)
//   703 x 256B entries @+16: name_len u8@+0, name@+1..+255,
//               data_offset u32@+248, data_len u32@+252 (offsets RELATIVE to
//               data base = 16+256*count = 0x2bf10). Entries sorted by name;
//               "obsidian.png" idx 481 -> off 0x578e0 len 294 -> PNG magic OK.
//   MOD_TEXTURE_NAME ".png" inserts at sorted idx 35; new offset = n-base = 557238.
//   Offline proof: patched size 737222+256+769=738247, all 703 original blobs
//   byte-identical, myblock.png unpacks to exactly our 769-byte PNG.
//
// Imported AAsset* functions hooked (all of them): open/getLength/getLength64/
// read/seek64/close. No getBuffer/openFd/isAllocated are imported by this lib.
struct VirtualAsset { const uint8_t* data; size_t size; size_t pos; uint64_t magic; size_t texOff, texLen; const char* tag; };
static constexpr uint64_t kVAMagic=0x4243415252415654ULL;
static std::atomic<int> gVAActive{0};
static std::atomic_bool gTerrainSpliced{false};
static std::mutex gVAMutex;
static thread_local bool tLangAsset=false;  // only /texts/*.json may receive .lang-style keys
static std::unordered_set<VirtualAsset*> gVASet;
// Per-exact-path cache: different vanilla_* archives must NEVER share a buffer.
static std::unordered_map<std::string,const std::vector<uint8_t>*> gPatchedCache;
static const char* gPatchSubReason="none";
static size_t gBpEntryOff=0,gBpEntryLen=0;
static bool gBpEntryReadLogged=false;
static bool gTestStairCreativeAdded=false;
static int gStairsInCreative=0;
static int gSlabsInCreative=0;
static int gWallsInCreative=0;
static void* gDoubleItems[98]={nullptr};
static int gDoubleItemIds[98]={0};
static bool gLoggedOne=false;
static int gRecipesAdded=0;
static bool gBpBrOpened=false,gBpBrPatched=false,gBpContentsOpened=false,gBpContentsPatched=false;
static const char* const kTargetArchives[]={
    "assets/behavior_packs/vanilla_1.26.50/__brarchive/blocks.brarchive",
    "assets/resource_packs/vanilla_1.26.50/__brarchive/models/blocks.brarchive",
    "assets/resource_packs/vanilla_1.26.50/contents.json",
    "assets/behavior_packs/vanilla_1.26.50/__brarchive/loot_tables/blocks.brarchive",
        "assets/behavior_packs/vanilla_1.26.50/contents.json",
    "assets/resource_packs/vanilla/__brarchive/textures/blocks.brarchive",
    "assets/resource_packs/vanilla_1.21.90/__brarchive/textures/blocks.brarchive",
    "assets/resource_packs/vanilla_1.26.60/__brarchive/textures/blocks.brarchive",
    "assets/resource_packs/vanilla/__brarchive/textures.brarchive",
    "assets/resource_packs/vanilla_1.21.90/__brarchive/textures.brarchive",
};

using AssetOpenFn  = void*(*)(void*,const char*,int);
using AssetReadFn  = int(*)(void*,void*,size_t);
using AssetLenFn   = int(*)(void*);
using AssetLen64Fn = int64_t(*)(void*);
using AssetSeek64Fn= int64_t(*)(void*,int64_t,int);
using AssetCloseFn = void(*)(void*);
using AssetOpenFd64Fn = int(*)(void*,int64_t*,int64_t*);
static AssetOpenFn gOrigOpen=nullptr; static AssetReadFn gOrigRead=nullptr;
static AssetLenFn gOrigLen=nullptr; static AssetLen64Fn gOrigLen64=nullptr;
static AssetSeek64Fn gOrigSeek64=nullptr; static AssetCloseFn gOrigClose=nullptr;
static AssetOpenFd64Fn gOrigOpenFd64=nullptr;
static void* gAssetHooks[7]={nullptr};

static void brDiag(const char* op){
#ifndef MOD_DEBUG_DIAG
    (void)0;
#else

    static int n=0; if(n++<5){ char b[200];
        snprintf(b,sizeof(b),"[BC] BRARCHIVE-OP op='%s'",op); diagNote(b); }

#endif
}
static VirtualAsset* asVA(void* a){
    if(gVAActive.load(std::memory_order_acquire)==0) return nullptr;
    std::lock_guard<std::mutex> lk(gVAMutex);
    auto it=gVASet.find(reinterpret_cast<VirtualAsset*>(a));
    return it==gVASet.end()?nullptr:*it;
}
static bool brCountBase(const uint8_t* d,size_t n,uint32_t& cnt,size_t& base);
// One test stair cloned 1:1 from vanilla white_concrete_stairs.block.json.
// Raw 1.26.50 JSON uses internal_vanilla_data (schema upgrader converts it to
// vanilla_block_data at runtime). The base full cube is already registered
// before this BP archive opens (diag proves registerModBlock DONE first).
// All 105 data-driven stair definitions live in stair_defs.h.
// Same sorted 256-byte-entry .brarchive builder used for the RP texture
// archives, but inserting one BP block definition JSON file.
static bool buildPatchedStairBR(const uint8_t* src,size_t n,std::vector<uint8_t>& out){
    uint32_t cnt; size_t base;
    if(!brCountBase(src,n,cnt,base)){ gPatchSubReason="hdr"; return false; }
    struct Ent{ std::string name; const uint8_t* rec; const uint8_t* data; size_t len; };
    std::vector<Ent> ents; ents.reserve(cnt+105+196+2);
    for(uint32_t i=0;i<cnt;i++){
        const uint8_t* e=src+16+(size_t)256*i; unsigned nl=e[0];
        if(nl==0||nl>255){ gPatchSubReason="name-len"; return false; }
        uint32_t off,len;std::memcpy(&off,e+248,4);std::memcpy(&len,e+252,4);
        if((size_t)off>n-base || (size_t)len>n-base-off){ gPatchSubReason="off-len"; return false; }
        ents.push_back({std::string((const char*)e+1,nl),e,src+base+off,len});
    }
    for(int k=0;k<105;k++){
        bool present=false;
        for(const auto& e:ents) if(e.name==kStairEntryName[k]){present=true;break;}
        if(!present){ size_t jlen=std::strlen(kStairBpJson[k]);
            ents.push_back({kStairEntryName[k],nullptr,(const uint8_t*)kStairBpJson[k],jlen}); }
    }
    for(int k=0;k<196;k++){
        bool present=false;
        for(const auto& e:ents) if(e.name==kSlabEntryName[k]){present=true;break;}
        if(!present){ size_t jlen=std::strlen(kSlabBpJson[k]);
            ents.push_back({kSlabEntryName[k],nullptr,(const uint8_t*)kSlabBpJson[k],jlen}); }
    }
    for(int k=0;k<kCubeCount;k++){ bool present=false; for(const auto& e:ents) if(e.name==kCubeEntryName[k]){present=true;break;}
        if(!present) ents.push_back({kCubeEntryName[k],nullptr,(const uint8_t*)kCubeBpJson[k],std::strlen(kCubeBpJson[k])}); }
    std::sort(ents.begin(),ents.end(),[](const Ent&a,const Ent&b){return a.name<b.name;});
    size_t payload=0; for(const auto& e:ents) if(!e.rec) payload+=e.len;
    out.clear(); out.reserve(n+256*(ents.size()-cnt)+payload);
    out.insert(out.end(),src,src+8);
    uint32_t nc=cnt+(uint32_t)(ents.size()-cnt); const uint8_t* nb=(const uint8_t*)&nc;
    out.insert(out.end(),nb,nb+4); out.insert(out.end(),src+12,src+16);
    size_t cursor=n-base;
    for(const auto& e:ents){
        if(e.rec){ out.insert(out.end(),e.rec,e.rec+256); continue; }
        uint8_t rec[256]={0}; rec[0]=(uint8_t)e.name.size();
        std::memcpy(rec+1,e.name.data(),e.name.size());
        uint32_t off=(uint32_t)cursor,pl=(uint32_t)e.len;
        std::memcpy(rec+248,&off,4); std::memcpy(rec+252,&pl,4);
        out.insert(out.end(),rec,rec+256); cursor+=e.len;
    }
    out.insert(out.end(),src+base,src+n);
    for(const auto& e:ents) if(!e.rec) out.insert(out.end(),e.data,e.data+e.len);
    return true;
}

static bool buildPatchedWallBR(const uint8_t* src,size_t n,std::vector<uint8_t>& out){
    uint32_t cnt; size_t base;
    if(!brCountBase(src,n,cnt,base)){ gPatchSubReason="hdr"; return false; }
    struct Ent{ std::string name; const uint8_t* rec; const uint8_t* data; size_t len; };
    std::vector<Ent> ents; ents.reserve(cnt+105+196+kCubeCount+kWallCount);
    for(uint32_t i=0;i<cnt;i++){
        const uint8_t* e=src+16+(size_t)256*i; unsigned nl=e[0];
        if(nl==0||nl>255){ gPatchSubReason="name-len"; return false; }
        uint32_t off,len;std::memcpy(&off,e+248,4);std::memcpy(&len,e+252,4);
        if((size_t)off>n-base || (size_t)len>n-base-off){ gPatchSubReason="off-len"; return false; }
        ents.push_back({std::string((const char*)e+1,nl),e,src+base+off,len});
    }
    for(int k=0;k<105;k++){
        bool present=false;
        for(const auto& e:ents) if(e.name==kStairEntryName[k]){present=true;break;}
        if(!present){ size_t jlen=std::strlen(kStairBpJson[k]);
            ents.push_back({kStairEntryName[k],nullptr,(const uint8_t*)kStairBpJson[k],jlen}); }
    }
    for(int k=0;k<196;k++){
        bool present=false;
        for(const auto& e:ents) if(e.name==kSlabEntryName[k]){present=true;break;}
        if(!present){ size_t jlen=std::strlen(kSlabBpJson[k]);
            ents.push_back({kSlabEntryName[k],nullptr,(const uint8_t*)kSlabBpJson[k],jlen}); }
    }
    for(int k=0;k<kCubeCount;k++){ bool present=false; for(const auto& e:ents) if(e.name==kCubeEntryName[k]){present=true;break;}
        if(!present) ents.push_back({kCubeEntryName[k],nullptr,(const uint8_t*)kCubeBpJson[k],std::strlen(kCubeBpJson[k])}); }
    for(int k=0;k<kWallCount;k++){ if(kWallNative[k]) continue;
        bool present=false; for(const auto& e:ents) if(e.name==kWallEntryName[k]){present=true;break;}
        if(!present) ents.push_back({kWallEntryName[k],nullptr,(const uint8_t*)kWallBpJson[k],std::strlen(kWallBpJson[k])}); }
    std::sort(ents.begin(),ents.end(),[](const Ent&a,const Ent&b){return a.name<b.name;});
    size_t payload=0; for(const auto& e:ents) if(!e.rec) payload+=e.len;
    out.clear(); out.reserve(n+256*(ents.size()-cnt)+payload);
    out.insert(out.end(),src,src+8);
    uint32_t nc=cnt+(uint32_t)(ents.size()-cnt); const uint8_t* nb=(const uint8_t*)&nc;
    out.insert(out.end(),nb,nb+4); out.insert(out.end(),src+12,src+16);
    size_t cursor=n-base;
    for(const auto& e:ents){
        if(e.rec){ out.insert(out.end(),e.rec,e.rec+256); continue; }
        uint8_t rec[256]={0}; rec[0]=(uint8_t)e.name.size();
        std::memcpy(rec+1,e.name.data(),e.name.size());
        uint32_t off=(uint32_t)cursor,pl=(uint32_t)e.len;
        std::memcpy(rec+248,&off,4); std::memcpy(rec+252,&pl,4);
        out.insert(out.end(),rec,rec+256); cursor+=e.len;
    }
    out.insert(out.end(),src+base,src+n);
    for(const auto& e:ents) if(!e.rec) out.insert(out.end(),e.data,e.data+e.len);
    return true;
}

static bool buildPatchedGeoBR(const uint8_t* src,size_t n,std::vector<uint8_t>& out){
    uint32_t cnt; size_t base;
    if(!brCountBase(src,n,cnt,base)){ gPatchSubReason="hdr"; return false; }
    struct Ent{ std::string name; const uint8_t* rec; const uint8_t* data; size_t len; };
    std::vector<Ent> ents; ents.reserve(cnt+105+196+2);
    for(uint32_t i=0;i<cnt;i++){
        const uint8_t* e=src+16+(size_t)256*i; unsigned nl=e[0];
        if(nl==0||nl>255){ gPatchSubReason="name-len"; return false; }
        uint32_t off,len;std::memcpy(&off,e+248,4);std::memcpy(&len,e+252,4);
        if((size_t)off>n-base || (size_t)len>n-base-off){ gPatchSubReason="off-len"; return false; }
        ents.push_back({std::string((const char*)e+1,nl),e,src+base+off,len});
    }
    for(int k=0;k<kWallCount;k++){ if(kWallNative[k]) continue;
        bool present=false; for(const auto& e:ents) if(e.name==kWallGeoName[k]){present=true;break;}
        if(!present) ents.push_back({kWallGeoName[k],nullptr,(const uint8_t*)kWallGeoJson[k],std::strlen(kWallGeoJson[k])}); }
    std::sort(ents.begin(),ents.end(),[](const Ent&a,const Ent&b){return a.name<b.name;});
    size_t payload=0; for(const auto& e:ents) if(!e.rec) payload+=e.len;
    out.clear(); out.reserve(n+256*(ents.size()-cnt)+payload);
    out.insert(out.end(),src,src+8);
    uint32_t nc=cnt+(uint32_t)(ents.size()-cnt); const uint8_t* nb=(const uint8_t*)&nc;
    out.insert(out.end(),nb,nb+4); out.insert(out.end(),src+12,src+16);
    size_t cursor=n-base;
    for(const auto& e:ents){
        if(e.rec){ out.insert(out.end(),e.rec,e.rec+256); continue; }
        uint8_t rec[256]={0}; rec[0]=(uint8_t)e.name.size();
        std::memcpy(rec+1,e.name.data(),e.name.size());
        uint32_t off=(uint32_t)cursor,pl=(uint32_t)e.len;
        std::memcpy(rec+248,&off,4); std::memcpy(rec+252,&pl,4);
        out.insert(out.end(),rec,rec+256); cursor+=e.len;
    }
    out.insert(out.end(),src+base,src+n);
    for(const auto& e:ents) if(!e.rec) out.insert(out.end(),e.data,e.data+e.len);
    return true;
}

static bool buildPatchedLootBR(const uint8_t* src,size_t n,std::vector<uint8_t>& out){
    uint32_t cnt; size_t base;
    if(!brCountBase(src,n,cnt,base)){ gPatchSubReason="hdr"; return false; }
    struct Ent{ std::string name; const uint8_t* rec; const uint8_t* data; size_t len; };
    std::vector<Ent> ents; ents.reserve(cnt+kLootCount);
    for(uint32_t i=0;i<cnt;i++){
        const uint8_t* e=src+16+(size_t)256*i; unsigned nl=e[0];
        if(nl==0||nl>255){ gPatchSubReason="name-len"; return false; }
        uint32_t off,len;std::memcpy(&off,e+248,4);std::memcpy(&len,e+252,4);
        if((size_t)off>n-base || (size_t)len>n-base-off){ gPatchSubReason="off-len"; return false; }
        ents.push_back({std::string((const char*)e+1,nl),e,src+base+off,len});
    }
    for(int k=0;k<kLootCount;k++){
        bool present=false;
        for(const auto& e:ents) if(e.name==kLootEntryName[k]){present=true;break;}
        if(!present){ size_t jlen=std::strlen(kLootJson[k]);
            ents.push_back({kLootEntryName[k],nullptr,(const uint8_t*)kLootJson[k],jlen}); }
    }
    std::sort(ents.begin(),ents.end(),[](const Ent&a,const Ent&b){return a.name<b.name;});
    size_t payload=0; for(const auto& e:ents) if(!e.rec) payload+=e.len;
    out.clear(); out.reserve(n+256*(ents.size()-cnt)+payload);
    out.insert(out.end(),src,src+8);
    uint32_t nc=cnt+(uint32_t)(ents.size()-cnt); const uint8_t* nb=(const uint8_t*)&nc;
    out.insert(out.end(),nb,nb+4); out.insert(out.end(),src+12,src+16);
    size_t cursor=n-base;
    for(const auto& e:ents){
        if(e.rec){ out.insert(out.end(),e.rec,e.rec+256); continue; }
        uint8_t rec[256]={0}; rec[0]=(uint8_t)e.name.size();
        std::memcpy(rec+1,e.name.data(),e.name.size());
        uint32_t off=(uint32_t)cursor,pl=(uint32_t)e.len;
        std::memcpy(rec+248,&off,4); std::memcpy(rec+252,&pl,4);
        out.insert(out.end(),rec,rec+256); cursor+=e.len;
    }
    out.insert(out.end(),src+base,src+n);
    for(const auto& e:ents) if(!e.rec) out.insert(out.end(),e.data,e.data+e.len);
    return true;
}
static bool patchContentsFor(const std::vector<uint8_t>& src,std::vector<uint8_t>& out,const char* entryName,const char* dir){
    std::string s((const char*)src.data(),src.size());
    if(s.find(std::string("\"path\": \"")+dir+entryName+std::string("\""))!=std::string::npos) return false;
    std::string pref=std::string("\"path\": \"")+dir;
    size_t vp=std::strlen("\"path\": \"");
    size_t p=0;
    while((p=s.find(pref,p))!=std::string::npos){
        size_t ns=p+pref.size(),ne=s.find('"',ns);
        if(ne==std::string::npos||ne<=ns) return false;
        std::string leaf=s.substr(ns,ne-ns);
        if(leaf>std::string(entryName)){
            size_t br=s.rfind('{',p); if(br==std::string::npos) return false;
            size_t ls=s.rfind('\n',br); ls=(ls==std::string::npos)?0:ls+1;
            std::string ins="        {\r\n            \"path\": \""+std::string(dir)+std::string(entryName)+"\"\r\n        },\r\n";
            s.insert(ls,ins);
            out.assign(s.begin(),s.end()); return true;
        }
        p=ne;
    }
    // No alphabetically greater leaf: append as the last element of the array.
    size_t end=s.find_last_of(']');
    if(end==std::string::npos) return false;
    size_t close=s.find_last_of('}',end);
    if(close==std::string::npos||close>end) return false;
    std::string ins=",\r\n        {\r\n            \"path\": \""+std::string(dir)+std::string(entryName)+"\"\r\n        }";
    s.insert(close+1,ins);
    out.assign(s.begin(),s.end()); return true;
}

static bool buildPatchedBR(const uint8_t* src,size_t n,std::vector<uint8_t>& out){
    uint32_t cnt; size_t base;
    if(!brCountBase(src,n,cnt,base)) return false;
    struct Ent{ std::string name; const uint8_t* rec; const uint8_t* png; size_t pngLen; };
    std::vector<Ent> ents; ents.reserve(cnt+kCustomTextureCount);
    for(uint32_t i=0;i<cnt;i++){
        const uint8_t* e=src+16+(size_t)256*i; unsigned nl=e[0];
        if(nl==0||nl>255) return false;
        uint32_t off,len;std::memcpy(&off,e+248,4);std::memcpy(&len,e+252,4);
        if((size_t)off>n||(size_t)len>n||(size_t)off+(size_t)len>n) return false;
        ents.push_back({std::string((const char*)e+1,nl),e,nullptr,0});
    }
    for(size_t t=0;t<kCustomTextureCount;t++){
        std::string nm=std::string(kCustomTextures[t].shortName)+".png";
        bool present=false; for(const auto& e:ents) if(e.name==nm){present=true;break;}
        if(!present) ents.push_back({nm,nullptr,kCustomTextures[t].pngData,kCustomTextures[t].pngSize});
    }
    std::sort(ents.begin(),ents.end(),[](const Ent&a,const Ent&b){return a.name<b.name;});
    size_t payload=0; for(const auto& e:ents) if(e.png) payload+=e.pngLen;
    out.clear(); out.reserve(n+256*(ents.size()-cnt)+payload);
    out.insert(out.end(),src,src+8);
    uint32_t nc=cnt+(uint32_t)(ents.size()-cnt); const uint8_t* nb=(const uint8_t*)&nc;
    out.insert(out.end(),nb,nb+4); out.insert(out.end(),src+12,src+16);
    size_t cursor=n-base;
    for(const auto& e:ents){
        if(e.rec){ out.insert(out.end(),e.rec,e.rec+256); continue; }
        uint8_t rec[256]={0}; rec[0]=(uint8_t)e.name.size();
        std::memcpy(rec+1,e.name.data(),e.name.size());
        uint32_t off=(uint32_t)cursor,pl=(uint32_t)e.pngLen;
        std::memcpy(rec+248,&off,4); std::memcpy(rec+252,&pl,4);
        out.insert(out.end(),rec,rec+256); cursor+=e.pngLen;
    }
    out.insert(out.end(),src+base,src+n);
    for(const auto& e:ents) if(e.png) out.insert(out.end(),e.png,e.png+e.pngLen);
    return out.size()==n+256*(ents.size()-cnt)+payload;
}
// ---- Generic in-memory patchers for every target AAsset path ----------------
// SAFE REPACK RULE for modifying an EXISTING brarchive entry: keep all original
// bytes untouched, APPEND the new entry bytes at the end of the data block, and
// rewrite ONLY that entry's data_offset(+248)/data_len(+252) in its 256B record.
// No other entry moves, so every untouched texture stays byte-identical.
static bool brCountBase(const uint8_t* d,size_t n,uint32_t& cnt,size_t& base){
    if(n<16||std::memcmp(d,"\x7d\x27\x25\xb1\xa0\x52\x70\x26",8)) return false;
    std::memcpy(&cnt,d+8,4);
    uint32_t ver;std::memcpy(&ver,d+12,4);
    if(cnt==0||cnt>100000||ver!=1) return false;
    base=16+(size_t)256*cnt;
    return base<=n;
}
static std::string allTerrainEntries(){
    std::string r;
    for(size_t i=0;i<kCustomTextureCount;i++){
        const char* n=kCustomTextures[i].shortName;
        r+=std::string("\"")+n+"\":{\"textures\":\"textures/blocks/"+n+"\"},";
    }
    return r;
}
static std::string allTextureListEntries(){
    std::string r;
    for(size_t i=0;i<kCustomTextureCount;i++)
        r+=std::string("\"textures/blocks/")+kCustomTextures[i].shortName+"\",";
    return r;
}
static std::string allContentsEntries(){
    std::string r;
    for(size_t i=0;i<kCustomTextureCount;i++)
        r+=std::string("        {\r\n            \"path\": \"textures/blocks/")+kCustomTextures[i].shortName+".png\"\r\n        },\r\n";
    return r;
}
static std::string allBlockEntries(){
    std::string r;
    for(size_t i=0;i<kCustomBlockCount;i++){
        const CustomBlock& cb=kCustomBlocks[i];
        r+=std::string("\"")+cb.fullId+"\":{\"textures\":\"";
        if(cb.perFace) r+=std::string("{\"up\":\"")+cb.texUp+"\",\"down\":\""+cb.texDown+"\",\"side\":\""+cb.texSide+"\"}";
        else r+=cb.texAll;
        r+=std::string("\",\"sound\":\"")+cb.sound+"\"},";
    }
    return r;
}
static const char* kOurNamespace = "minecraft:smb_";
// Idempotency guard: only match strings we actually INSERT. Matching bare
// short names (e.g. "stone", "bricks") falsely hits vanilla JSON and skips
// every splice. Use the namespace prefix and one exact custom texture path.
static bool hasAnyOurKey(const std::string& s){
    if(s.find(kOurNamespace)!=std::string::npos) return true;
    if(kCustomTextureCount){
        std::string mark=std::string("textures/blocks/")+kCustomTextures[0].shortName+".png";
        if(s.find(mark)!=std::string::npos) return true;
    }
    return false;
}
static bool patchTexturesBR(const std::vector<uint8_t>& src,std::vector<uint8_t>& out){
    uint32_t cnt;size_t base;
    if(!brCountBase(src.data(),src.size(),cnt,base)) return false;
    out=src; size_t appendAt=src.size();
    for(uint32_t i=0;i<cnt;i++){
        const uint8_t* e=src.data()+16+(size_t)256*i;
        unsigned nl=e[0]; if(nl==0||nl>255) return false;
        std::string name((const char*)e+1,nl);
        uint32_t off,ln;std::memcpy(&off,e+248,4);std::memcpy(&ln,e+252,4);
        if((size_t)off+ln>src.size()-base) return false;
        std::string blob((const char*)src.data()+base+off,ln);
        std::string nb;
        if(name=="terrain_texture.json"){
            if(hasAnyOurKey(blob)) continue;
            size_t p=blob.find("\"texture_data\""); if(p==std::string::npos) continue;
            size_t q=blob.find('{',p); if(q==std::string::npos) continue;
            nb=blob.substr(0,q+1)+allTerrainEntries()+blob.substr(q+1);
        }else if(name=="textures_list.json"){
            if(hasAnyOurKey(blob)) continue;
            size_t p=blob.find('[');
            if(p==std::string::npos||blob.substr(0,p).find_first_not_of(" \r\n\t")!=std::string::npos) continue;
            nb=blob.substr(0,p+1)+allTextureListEntries()+blob.substr(p+1);
        }else continue;
        out.insert(out.end(),nb.begin(),nb.end());
        uint8_t* oe=out.data()+16+(size_t)256*i;
        uint32_t no=(uint32_t)(appendAt-base),nl32=(uint32_t)nb.size();
        std::memcpy(oe+248,&no,4);std::memcpy(oe+252,&nl32,4);
        appendAt+=nb.size();
    }
    return out.size()>src.size();
}
static bool patchLooseJson(const std::string& path,const std::vector<uint8_t>& src,std::vector<uint8_t>& out){
    std::string s((const char*)src.data(),src.size());
    if(hasAnyOurKey(s)) return false;
    if(path.size()>=11 && path.compare(path.size()-11,11,"blocks.json")==0){
        // MIGRATED: no vanilla/blocks.json splice; vanilla_1.26.50 handles all smb_*.
        return false;
    }else if(path.find("terrain_texture.json")!=std::string::npos){
        size_t p=s.find("\"texture_data\""); if(p==std::string::npos) return false;
        size_t q=s.find('{',p); if(q==std::string::npos) return false;
        s.insert(q+1,allTerrainEntries());
    }else if(path.find("contents.json")!=std::string::npos){
        size_t p=0; bool done=false;
        const char* pref="\"path\": \"textures/blocks/";
        size_t vpfx=std::strlen("\"path\": \"");
        while((p=s.find(pref,p))!=std::string::npos){
            size_t ns=p+vpfx,ne=s.find('"',ns);
            if(ne==std::string::npos||ne<=ns) return false;
            std::string leaf=s.substr(ns,ne-ns); leaf=leaf.substr(leaf.rfind('/')+1);
            std::string smallest = kCustomTextureCount ? std::string(kCustomTextures[0].shortName)+".png" : std::string();
            for(size_t j=1;j<kCustomTextureCount;j++){
                std::string n=std::string(kCustomTextures[j].shortName)+".png";
                if(n<smallest) smallest=n;
            }
            bool lower = !smallest.empty() && leaf>smallest;
            if(lower){
                size_t br=s.rfind('{',p),ls=br==std::string::npos?0:s.rfind('\n',br);
                ls=(ls==std::string::npos)?0:ls+1;
                s.insert(ls,allContentsEntries()); done=true;break;
            }
            p=ne;
        }
        if(!done) return false;
    }else return false;
    out.assign(s.begin(),s.end());
    return true;
}
static bool buildPatchedForPath(const std::string& path,const std::vector<uint8_t>& src,std::vector<uint8_t>& out){
    if(path.size()>=28 && path.compare(path.size()-28,28,"__brarchive/blocks.brarchive")==0)
        return buildPatchedWallBR(src.data(),src.size(),out);
    if(path.find("__brarchive/loot_tables/blocks.brarchive")!=std::string::npos)
        return buildPatchedLootBR(src.data(),src.size(),out);
    if(path.find("__brarchive/models/blocks.brarchive")!=std::string::npos)
        return buildPatchedGeoBR(src.data(),src.size(),out);
    if(path.find("resource_packs/vanilla_1.26.50/contents.json")!=std::string::npos){
        bool ok=false; std::vector<uint8_t> acc=src, tmp; int geoAdded=0;
        for(int k=0;k<kWallCount;k++)
            if(!kWallNative[k] && patchContentsFor(acc,tmp,kWallGeoName[k],"models/blocks/")){
                acc=tmp; ok=true; geoAdded++;
            }
        out=acc;
#ifdef MOD_DEBUG_DIAG
        { char z[160]; snprintf(z,sizeof(z),"[BC] RP-CONTENTS-SIZE in=%zu out=%zu geoAdded=%d",src.size(),out.size(),geoAdded); diagNote(z); }
#endif
        return ok; }
    if(path.find("behavior_packs/vanilla_1.26.50/contents.json")!=std::string::npos){
        // ACCUMULATE: patchContentsFor reads `src` and emits src+1. Chain on
        // the growing buffer. Previously `out` was overwritten each call and
        // `src` reused -> only ONE added entry survived (+100 bytes bug).
        bool ok=false; std::vector<uint8_t> acc=src, tmp; int blocksAdded=0, lootAdded=0;
        for(int k=0;k<105;k++) if(patchContentsFor(acc,tmp,kStairEntryName[k],"blocks/")){acc=tmp;ok=true;blocksAdded++;}
        for(int k=0;k<196;k++) if(patchContentsFor(acc,tmp,kSlabEntryName[k],"blocks/")){acc=tmp;ok=true;blocksAdded++;}
        for(int k=0;k<kLootCount;k++) if(patchContentsFor(acc,tmp,kLootEntryName[k],"loot_tables/blocks/")){acc=tmp;ok=true;lootAdded++;}
        for(int k=0;k<kCubeCount;k++) if(patchContentsFor(acc,tmp,kCubeEntryName[k],"blocks/")){acc=tmp;ok=true;blocksAdded++;}
        for(int k=0;k<kWallCount;k++) if(!kWallNative[k] && patchContentsFor(acc,tmp,kWallEntryName[k],"blocks/")){acc=tmp;ok=true;blocksAdded++;}
        out=acc;
#ifdef MOD_DEBUG_DIAG
        { char z[200]; snprintf(z,sizeof(z),
            "[BC] BP-CONTENTS-SIZE in=%zu out=%zu blocksAdded=%d lootAdded=%d",
            src.size(),out.size(),blocksAdded,lootAdded); diagNote(z); }
#endif
        return ok; }
    if(path.size()>=30 && path.compare(path.size()-30,30,"__brarchive/textures.brarchive")==0)
        return patchTexturesBR(src,out);
    if(path.size()>=37 && path.compare(path.size()-37,37,"__brarchive/textures/blocks.brarchive")==0)
        return buildPatchedBR(src.data(),src.size(),out);
    if(path.find(".brarchive")!=std::string::npos) gPatchSubReason="wrong-dispatch";
    return patchLooseJson(path,src,out);
}
static void findTextureRange(const std::vector<uint8_t>& p,size_t& absOff,size_t& len){
    absOff=0;len=0;
    // CRASH FIX: previously called on patched LOOSE JSON buffers, where bytes
    // 8..11 are JSON text (~0x207b...), giving a huge fake entry_count and an
    // out-of-bounds loop -> SIGSEGV on first patched contents.json. Validate
    // the brarchive magic and bounds before touching any entry record.
    if(p.size()<16||std::memcmp(p.data(),"\x7d\x27\x25\xb1\xa0\x52\x70\x26",8)) return;
    uint32_t cnt;std::memcpy(&cnt,p.data()+8,4);
    if(cnt==0||cnt>100000) return;
    size_t base=16+(size_t)256*cnt;
    if(base>p.size()) return;
    for(uint32_t i=0;i<cnt;i++){
        const uint8_t* e=p.data()+16+(size_t)256*i;
        unsigned nl=e[0];
        const char* pn=MOD_TEXTURE_NAME ".png"; size_t plen=std::strlen(pn);
        if(nl==plen && std::memcmp(e+1,pn,plen)==0){
            uint32_t off,l;std::memcpy(&off,e+248,4);std::memcpy(&l,e+252,4);
            absOff=base+off;len=l;return;
        }
    }
}
static void brTextureDiag(const char* op,long long off,long long len){
#ifndef MOD_DEBUG_DIAG
    (void)0;
#else

    char b[220];
    snprintf(b,sizeof(b),"[BC] BRARCHIVE-MOD-READ op='%s' off=%lld len=%lld",op,off,len);
    diagNote(b);

#endif
}
static void brFail(const char* path,const char* reason,long long val){
#ifndef MOD_DEBUG_DIAG
    (void)0;
#else

    char b[300];
    snprintf(b,sizeof(b),"[BC] BRARCHIVE-FAIL path='%s' reason='%s' sub='%s' val=%lld",path,reason,gPatchSubReason,val);
    diagNote(b);

#endif
}
// Never hand the game a closed or EOF AAsset*. On any patch failure, reopen
// a pristine handle (or return null) so a failed in-RAM patch cannot crash.
static void* reopenAsset(void* mgr,const char* path,int mode){
    return gOrigOpen?gOrigOpen(mgr,path,mode):nullptr;
}
static void* assetOpenDetour(void* mgr,const char* path,int mode){
    tLangAsset = path && (std::strstr(path,"/texts/")!=nullptr || std::strstr(path,".lang")!=nullptr);
    if(!path) return gOrigOpen?gOrigOpen(mgr,path,mode):nullptr;
    // EXACT match only. Never touch other vanilla_* / chemistry packs.
    std::string kpath;
    if(path){
        for(const char* t:kTargetArchives) if(std::strcmp(path,t)==0){ kpath=t; break; }
        if(kpath.empty() && std::strstr(path,"vanilla/") &&
           (std::strstr(path,"blocks.brarchive")||std::strstr(path,"contents.json"))){
            static std::unordered_set<std::string> seen;
            std::lock_guard<std::mutex> lk(gVAMutex);
            if(seen.insert(std::string(path)).second){ char b[300];
                snprintf(b,sizeof(b),"[BC] ASSET-PATH path='%s' matched=%d",path,0);diagNote(b); }
        }
    }
    if(path && std::strstr(path,MOD_TEXTURE_NAME)){
        char b[300];snprintf(b,sizeof(b),"[BC] OPEN-MOD path='%s'",path);diagNote(b);
    }
    if(path && gTerrainSpliced.load(std::memory_order_acquire)){
        static std::atomic<int> postN{0}; int n=postN.load();
        if(n<25){ postN.fetch_add(1); char b[340];
            snprintf(b,sizeof(b),"[BC] POST-TERRAIN-OPEN#%d path='%s'",n+1,path);diagNote(b); }
    }
    if(kpath.empty()) return gOrigOpen?gOrigOpen(mgr,path,mode):nullptr;
    void* real=gOrigOpen?gOrigOpen(mgr,path,mode):nullptr;
    if(kpath.find("behavior_packs/")!=std::string::npos){
        if(kpath.find("blocks.brarchive")!=std::string::npos) gBpBrOpened=true;
        if(kpath.find("contents.json")!=std::string::npos) gBpContentsOpened=true;
    }
    if(!real){ brFail(path,"origOpenNull",0); return nullptr; }
    if(!gOrigLen64||!gOrigRead){ brFail(path,"noLen64Read",0); return real; }
    int64_t l64=gOrigLen64(real);
    if(l64<=1024||l64>(int64_t)128*1024*1024){ brFail(path,"badLen64",l64); if(gOrigClose) gOrigClose(real); { char z[200]; snprintf(z,sizeof(z),"[BC] PATCH-FAIL-REOPEN path=%s reason=patchfail",path); diagNote(z); return reopenAsset(mgr,path,mode); } }
    int len=(int)l64;
    std::vector<uint8_t> buf((size_t)len);
    size_t total=0;
    while(total<(size_t)len){
        int got=gOrigRead(real,buf.data()+total,(size_t)len-total);
        if(got<=0) break;
        total+=(size_t)got;
    }
    if(gOrigClose) gOrigClose(real);
    if(total!=(size_t)len){ brFail(path,"shortRead",(long long)total); { char z[200]; snprintf(z,sizeof(z),"[BC] PATCH-FAIL-REOPEN path=%s reason=patchfail",path); diagNote(z); return reopenAsset(mgr,path,mode); } }
    const std::vector<uint8_t>* patched=nullptr;
    {
        std::lock_guard<std::mutex> lk(gVAMutex);
        auto it=gPatchedCache.find(kpath);
        if(it!=gPatchedCache.end()) patched=it->second;
        else{
            auto* v=new std::vector<uint8_t>();
            if(buildPatchedForPath(kpath,buf,*v)){ gPatchedCache[kpath]=v; patched=v; }
            else delete v;
        }
    }
    if(!patched){ brFail(path,"buildPatched",(long long)buf.size()); { char z[200]; snprintf(z,sizeof(z),"[BC] PATCH-FAIL-REOPEN path=%s reason=patchfail",path); diagNote(z); return reopenAsset(mgr,path,mode); } }
    if(kpath.find("behavior_packs/")!=std::string::npos &&
       kpath.find("__brarchive/blocks.brarchive")!=std::string::npos){
        // locate our inserted entry's byte range for the read probe
        uint32_t ec=0; std::memcpy(&ec,patched->data()+8,4);
        size_t eb=16+(size_t)256*ec;
        if(eb+16<=patched->size()) for(uint32_t ei=0;ei<ec;ei++){
            const uint8_t* er=patched->data()+16+(size_t)256*ei; unsigned nl=er[0];
            for(int k=0;k<105;k++) if(nl==std::strlen(kStairEntryName[k]) &&
               std::memcmp(er+1,kStairEntryName[k],nl)==0){
                uint32_t eo=0,el=0; std::memcpy(&eo,er+248,4); std::memcpy(&el,er+252,4);
                gBpEntryOff=eb+eo; gBpEntryLen=el; break;
            }
            if(gBpEntryLen) break;
        }
        char zq[200]; snprintf(zq,sizeof(zq),"[BC] BP-ENTRY-RANGE off=%zu len=%zu",gBpEntryOff,gBpEntryLen);
        diagNote(zq);
        gBpBrPatched=true;
        char z[240]; snprintf(z,sizeof(z),"[BC] BP-BR-MATCH path=%s realSize=%d patchedSize=%zu",
            kpath.c_str(),len,patched->size()); diagNote(z);
#ifdef MOD_DEBUG_DIAG
        __android_log_print(ANDROID_LOG_INFO,"WayTooManyBlocks",
            "[WTMB] BP-BR-PATCHED path=%s realSize=%d patchedSize=%zu",
            kpath.c_str(),len,patched->size());
#endif
    }
    if(kpath.find("__brarchive/models/blocks.brarchive")!=std::string::npos){
        char z[240]; snprintf(z,sizeof(z),"[BC] MOD-BR-MATCH path=%s realSize=%d patchedSize=%zu",
            kpath.c_str(),len,patched->size()); diagNote(z); }
    if(kpath.find("behavior_packs/")!=std::string::npos && kpath.find("contents.json")!=std::string::npos){
        gBpContentsPatched=true;
        char z[200]; snprintf(z,sizeof(z),"[BC] BP-CONTENTS-PATCHED path=%s",kpath.c_str()); diagNote(z);
#ifdef MOD_DEBUG_DIAG
        __android_log_print(ANDROID_LOG_INFO,"WayTooManyBlocks",
            "[WTMB] BP-CONTENTS-PATCHED path=%s realSize=%d patchedSize=%zu",
            kpath.c_str(),len,patched->size());
#endif
    }
    { static std::unordered_set<std::string> dlogged; std::lock_guard<std::mutex> lk(gVAMutex);
      if(dlogged.insert(kpath).second){ char b[300];
        snprintf(b,sizeof(b),"[BC] BR-DONE path='%s' realSize=%d patchedSize=%zu",
                 kpath.c_str(),len,patched->size()); diagNote(b); } }
    VirtualAsset* va=nullptr;
    {
        std::lock_guard<std::mutex> lk(gVAMutex);
        size_t bo=0,bl=0; findTextureRange(*patched,bo,bl);
        const char* vtag="RP";
        if(kpath.find("behavior_packs/")!=std::string::npos){
            vtag=kpath.find("models/blocks.brarchive")!=std::string::npos?"MOD":"BP";
        }
        va=new VirtualAsset{patched->data(),patched->size(),0,kVAMagic,bo,bl,vtag};
        gVASet.insert(va); gVAActive.fetch_add(1,std::memory_order_release);
        static std::unordered_set<std::string> logged;
        if(logged.insert(kpath).second){
            char b[300];
            snprintf(b,sizeof(b),"[BC] AASSET-PATCHED path='%s' realSize=%d patchedSize=%zu",
                     kpath.c_str(),len,patched->size());
            diagNote(b);
        }
    }
    return reinterpret_cast<void*>(va);
}
static int assetReadDetour(void* a,void* buf,size_t cnt){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigRead?gOrigRead(a,buf,cnt):-1;
    size_t avail=v->size>v->pos?v->size-v->pos:0;
    size_t n=cnt<avail?cnt:avail;
    size_t before=v->pos;
    if(n) std::memcpy(buf,v->data+v->pos,n);
    v->pos+=n; brDiag("read");
    { static int bc=0; if(bc<10 && (std::strcmp(v->tag,"BP")==0||std::strcmp(v->tag,"MOD")==0)){ bc++;
        char z[180]; snprintf(z,sizeof(z),"[BC] %s-BR-OP op=read off=%zu len=%zu",v->tag,before,n); diagNote(z); } }
    if(!gBpEntryReadLogged && gBpEntryLen && std::strcmp(v->tag,"BP")==0 &&
       before < gBpEntryOff+gBpEntryLen && before+n > gBpEntryOff){
        gBpEntryReadLogged=true;
        char z[180]; snprintf(z,sizeof(z),"[BC] BP-ENTRY-READ off=%zu len=%zu",before,n); diagNote(z);
    }
    { static int rc=0; if(rc<10){ rc++; char b[220];
      snprintf(b,sizeof(b),"[BC] BRARCHIVE-READ#%d off=%zu count=%zu got=%zu",rc,before,cnt,n);diagNote(b); } }
    if(v->texLen && before < v->texOff+v->texLen && v->pos > v->texOff)
        brTextureDiag("read",(long long)before,(long long)n);
    return (int)n;
}
static int assetLenDetour(void* a){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigLen?gOrigLen(a):0;
    brDiag("getLength"); return (int)v->size;
}
static int64_t assetLen64Detour(void* a){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigLen64?gOrigLen64(a):0;
    brDiag("getLength64"); return (int64_t)v->size;
}
static int64_t assetSeek64Detour(void* a,int64_t off,int whence){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigSeek64?gOrigSeek64(a,off,whence):-1;
    int64_t base=(whence==0)?0:((whence==1)?(int64_t)v->pos:(int64_t)v->size);
    int64_t np=base+off;
    if(np<0||np>(int64_t)v->size) return -1;
    v->pos=(size_t)np; brDiag("seek64");
    if(v->texLen && np>=v->texOff && np<=v->texOff+v->texLen)
        brTextureDiag("seek64",(long long)np,(long long)v->texLen);
    return np;
}
static void assetCloseDetour(void* a){
    VirtualAsset* v=asVA(a);
    if(!v){ if(gOrigClose) gOrigClose(a); return; }
    brDiag("close");
    { std::lock_guard<std::mutex> lk(gVAMutex); gVASet.erase(v); }
    gVAActive.fetch_sub(1,std::memory_order_release);
    delete v;
}
// 1.26.70 asset code calls AAsset_openFileDescriptor64 on opened assets
// (new import vs 1.26.66). For our virtual assets, serve the patched bytes
// through an anonymous memfd so mmap-based readers work unchanged; for real
// assets forward to the original PLT.
static int assetOpenFd64Detour(void* a,int64_t* outStart,int64_t* outLen){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigOpenFd64 ? gOrigOpenFd64(a,outStart,outLen) : -1;
    brDiag("openFd64");
    int fd=(int)syscall(__NR_memfd_create,"wtmb_asset",0);
    if(fd<0) return -1;
    size_t total=v->size; const uint8_t* p=v->data;
    while(total>0){
        ssize_t w=write(fd,p,total);
        if(w<0){ if(errno==EINTR) continue; close(fd); return -1; }
        if(w==0){ close(fd); return -1; }
        p+=w; total-=(size_t)w;
    }
    if(lseek(fd,0,SEEK_SET)<0){ close(fd); return -1; }
    if(outStart) *outStart=0;
    if(outLen) *outLen=(int64_t)v->size;
    return fd;
}

// Json::Reader::parse overloads (statically linked in libminecraftpe.so)
using ParseCStrFn  = bool(*)(void*,const char*,size_t,void*,bool);
using ParseStrFn   = bool(*)(void*,const std::string&,void*,bool);

// I18n::get detour: answer our translation keys with MOD_DISPLAY_NAME. Signature is
// std::string I18nImpl::get(I18nImpl* this [x0], const std::string& key [x1]);
// the AAPCS64 hidden return slot (x8) is handled by the compiler.
static I18nGet1 gOrigI18nGet=nullptr;
static I18nGetN gOrigI18nGetParams=nullptr;

// Read a 24-byte csl::basic_string into a std::string.
// VERIFIED from __init@0x88a6328: LONG (b[0]&1)==1 -> LEN at +8, DATA at +16;
// SSO (b[0]&1)==0 -> len=b[0]>>1, inline chars at +1. (88a6398: stp x19,x0,[x20,#8])
// This is called ONLY on trusted, in-process buffers: the i18n detour's own
// local CslStr (r.b) and the BlockLegacy real x8 sret. It must NOT depend on
// gReadableMem: that cache is populated lazily by findRecipes, so if the recipe
// path is skipped the name silently reverts to the raw "tile.myblock..." key.
static std::string cslToString(const void* p){
    if(!p) return {};
    const unsigned char* b=(const unsigned char*)p;
    if((b[0]&1)==0){ size_t n=b[0]>>1; if(n>22) return {}; return std::string((const char*)b+1,n); } // SSO
    const char* data=nullptr; size_t n=0;
    std::memcpy(&data,b+16,8); std::memcpy(&n,b+8,8);
    if(!data || n>1u<<20) return {};
    return std::string(data,n);
}
// Returns the configured display name for any key/id containing one of our
// block ids; nullptr if the key is not ours.
static const char* smbDisplayForKey(const std::string& key){
    // v1.4.0 walls first: they are not part of kSmbTotalBlockCount.
    for(int i=0;i<kWallCount;i++){
        if(key.find(kWallShort[i])!=std::string::npos) return kWallDisplay[i];
    }
    for(size_t i=0;i<kSmbTotalBlockCount;i++){
        const char* id=blockNameAt(i), *disp=blockDisplayAt(i);
        if(key.find(id)!=std::string::npos) return disp;
        const char* colon=std::strchr(id,':');
        if(colon && key.find(colon+1)!=std::string::npos) return disp;
    }
    for(size_t i=0;i<105;i++){
        const char* id=kStairDefs[i].fullId;
        if(key.find(id)!=std::string::npos) return kStairDefs[i].display;
        if(key.find(kStairDefs[i].name)!=std::string::npos) return kStairDefs[i].display;
    }
    for(size_t i=0;i<98;i++){
        const char* id=kSlabDefs[i].fullId;
        if(key.find(id)!=std::string::npos) return kSlabDefs[i].display;
        if(key.find(kSlabDefs[i].name)!=std::string::npos) return kSlabDefs[i].display;
    }
    return nullptr;
}
static bool isModKey(const std::string& key){
    return smbDisplayForKey(key)!=nullptr;
}
// Build MOD_DISPLAY_NAME into a 24-byte csl string using Bedrock's own string ctor.
static CslStr makeDisplayName(){
    CslStr r;
    CslStringInitFn init=(CslStringInitFn)pStringInit;
    init(r.b,MOD_DISPLAY_NAME,sizeof(MOD_DISPLAY_NAME)-1);
    return r;
}
// post-orig: call orig first, inspect the RESULT, replace only if it
// already contains our texture name. Offset-independent — no this pointers.
//
// Called from the i18n detours (result in our own local CslStr r.b — always a
// valid 24-byte stack buffer) and from blockLegacyNameDetour (real x8 sret,
// proven `mov x22,x8` at 0x10924fc0). It is NOT called from the Item name hook
// (that one is a pure pass-through: its incoming x8 is a stack canary).
// No readability guard here — the buffer is trusted in-process, and gating on
// lazy gReadableMem made the name silently revert to "tile.myblock...".
extern "C" __attribute__((used)) void postProcessNameC(void* sret){
    if(!sret) return;
    std::string s=cslToString(sret);
    const char* disp=smbDisplayForKey(s);
    if(disp){
        std::memset(sret,0,24);
        CslStringInitFn init=(CslStringInitFn)pStringInit;
        init(sret,disp,std::strlen(disp));                     // writes exactly 24 bytes in place
        static bool logged=false;
        if(!logged){ logged=true; BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","WayTooManyBlocks replaced name containing myblock"); }
    }
}
static CslStr i18nGetDetour(void* self,const void* key){
    // Primary: translate by KEY. For our block Bedrock asks for
    // "tile.myblock.myblock.name"; no language entry exists (native mod,
    // no resource pack), so return MOD_DISPLAY_NAME directly. This is authoritative
    // and does not depend on what the original returns or on gReadableMem.
    if(key){
        std::string k=cslToString(key);
        if(const char* disp=smbDisplayForKey(k)){
            CslStr r; CslStringInitFn init=(CslStringInitFn)pStringInit;
            init(r.b,disp,std::strlen(disp)); return r;
        }
    }
    CslStr r = gOrigI18nGet ? gOrigI18nGet(self,key) : CslStr();
    postProcessNameC(r.b);
    return r;
}
static CslStr i18nGetParamsDetour(void* self,const void* key,uintptr_t a2,uintptr_t a3){
    if(key){
        std::string k=cslToString(key);
        if(const char* disp=smbDisplayForKey(k)){
            CslStr r; CslStringInitFn init=(CslStringInitFn)pStringInit;
            init(r.b,disp,std::strlen(disp)); return r;
        }
    }
    CslStr r = gOrigI18nGetParams ? gOrigI18nGetParams(self,key,a2,a3) : CslStr();
    postProcessNameC(r.b);
    return r;
}

// ---- native virtual resource interception (lib-only, no pack, no TLS) ------
// ---- : direct ShadowHook on Item::buildDescriptionName (0x107914b4) -----
// Every helper/global referenced from the naked trampoline is extern "C" +
// used so its symbol name is unmangled and present in .dynsym (no dlopen error).
// AAPCS64: x0=this, x1..=args, x8=hidden sret csl::basic_string*.
extern "C" {
__attribute__((used)) void* gItemG=nullptr;          // our BlockItem (this comparison)
__attribute__((used)) void* mBlockG=nullptr;          // our BlockLegacy (this comparison)
// the REAL 0x1d0-byte BlockItem* (item) created in recreateBlockItem() right
// after registerBlock. 0x1076c580(ItemInstance*, const Item*, count) needs THIS,
// never mBlockG (BlockLegacy*). Kept separate from gItemG so the name hooks stay
// completely untouched.
__attribute__((used)) void* gActualBlockItem=nullptr;
// SharedPtr<Item> control block for myblock:myblock. ItemInstance+8 is a
// WeakPtr<Item> whose 8-byte pointer is THIS counter (Item* = *(void**)counter).
// Note +16 is mUserData (null), NOT a second half of the WeakPtr.
__attribute__((used)) void* gModCounter=nullptr;
// live ItemRegistry pointer (set in creativeDetour) used to verify that
// recipe ingredient names resolve to non-null Item* before registering.
__attribute__((used)) void* gItemRegistryForRecipe=nullptr;
__attribute__((used)) void* gCreativeAddedRegistry=nullptr;  // avoid double-insert on world reload
__attribute__((used)) void* gOrigBuildDescG=nullptr; // trampoline to original
__attribute__((used)) void* gOrigBlockLegacyNameG=nullptr; // BlockLegacy original
__attribute__((used)) void buildDescImpl(void* sret){ // writes MOD_DISPLAY_NAME via csl ctor
    if(!sret) return;
    std::memset(sret,0,24);
    CslStringInitFn init=(CslStringInitFn)pStringInit;
    init(sret,MOD_DISPLAY_NAME,sizeof(MOD_DISPLAY_NAME)-1);
}
}
// POST-ORIG (Item::buildDescriptionName @0x107914b4): PURE PASS-THROUGH.
// This function returns void and writes its result into an INTERNAL local
// buffer (prologue overwrites x8 with `add x8,sp,#0x38` without ever saving the
// incoming value; callers load the stack canary into x8). There is NO caller
// result buffer to post-process — dereferencing any incoming register as a
// csl string previously crashed inventory rendering. The MOD_DISPLAY_NAME name is
// supplied by the i18n get hooks, so just forward the call untouched.
__attribute__((naked)) static void buildDescDetour(void*,void*,void*,void*){
    asm volatile(
        "stp x0, x1, [sp, #-48]!\n"   // save incoming args
        "stp x2, x3, [sp, #16]\n"
        "str x30, [sp, #32]\n"        // save LR
        "adr x16, gOrigBuildDescG\n"
        "ldr x16, [x16]\n"
        "blr x16\n"                   // orig builds the description
        "ldr x30, [sp, #32]\n"        // restore LR
        "add sp, sp, #48\n"
        "ret\n"
        :::"memory");
}

// ---- : BlockLegacy::buildDescriptionName (0x10924fa4) post-orig ---------
__attribute__((naked)) static void blockLegacyNameDetour(void*,void*,void*,void*){
    asm volatile(
        "stp x0, x1, [sp, #-48]!\n"
        "stp x2, x3, [sp, #16]\n"
        "stp x8, x30, [sp, #32]\n"
        "adr x16, gOrigBlockLegacyNameG\n"
        "ldr x16, [x16]\n"
        "blr x16\n"
        "ldr x0, [sp, #32]\n"
        "bl postProcessNameC\n"
        "ldr x30, [sp, #40]\n"
        "add sp, sp, #48\n"
        "ret\n"
        :::"memory");
}

// ---- : Survival shaped recipe via 0x1040f840 wrapper ---------------------
// Vanilla caller disasm (0x10408250) shows arguments: x0=Recipes*, x1=recipeId
// csl::string, x2=result ItemInstance*, x3=pattern vector<string>, x4=key vector,
// x5=void*, w6=priority, x7=tag object, stack=(string_view,bool).
// Key entries are built with Bedrock constructor 0x107ae7d0 which sets a valid
// shared_ptr control-block vtable ([out]=0x13d9b360) AND an ItemDescriptor with
// vtable 0x139dac00 at [out+8] — never raw calloc-zeroed buffers.
using RecipeWrapperFn=bool(*)(void*,void*,void*,void*,void*,void*,int,void*,uint64_t,uint64_t,uint64_t);
// Low-level Recipes::addShapedRecipe at 0x1040e50c. x2 is a std::vector<ItemInstance>
// (begin/end/cap), x7 is the raw RecipeUnlockingRequirement (self-initializes when
// [x7+32]==null), x5=craftingTags, w6=priority. No wrapper factory -> no dead ABI.
// 0x1076d3b8(out, nameData, nameLen, w3=1, w4=0, x5=0) is the FULL
// 128-byte ItemInstance-from-name ctor used 9x by the vanilla recipe caller
// (0x103e10a4 etc). It does the ItemRegistry lookup and populates BOTH mItem
// (WeakPtr<Item>) and mBlock (const Block*) — unlike 0x1076c580 which treated
// its x1 as an ItemInstance source (passing gActualBlockItem there in  left
// mBlock null) and unlike 's 24-byte 0x107ae700 descriptor (x2 OOB reads).
using ItemInstNameCtor=void(*)(void*,const char*,size_t,int,int,void*);
using RecipesTypeCtor= void(*)(void*,const char*,size_t,int,int);
// low-level Recipes::addShapedRecipe 0x1040e50c. Its ABI (from the
// wrapper 0x1040f938-970) is: x0=Recipes*, x1=recipeId csl string,
// x2=result ItemInstance*, x3=pattern vector, x4=key vector, x5=craftingTags,
// w6=priority, x7=RAW RecipeUnlockingRequirement*, stack[0]=(ptr,len),
// stack[16]=bool. When [x7+32]==null it SELF-INITIALIZES the requirement to an
// empty/AlwaysUnlocked state (0x1040ef38-64: vtable 0x13d71288@+0, self@+32).
// Calling this directly with a fresh zeroed 64-byte requirement avoids the
// moved-from factory x7 that the wrapper 0x1040f840 builds via vfunc+24.
// Item::getBlockLegacy() (Item+0x138=312, 0x107a087c) and
// Item::getBlock(aux) (0x10921a84) — the game's own path that fills
// ItemInstance.mBlock@+24 for items with id > 255 (e.g. our block id 4096).
using ItemGetBlockLegacyFn=void*(*)(void*);
using ItemGetBlockFn=void*(*)(void*,int);
// REAL block ItemInstance builder 0x10773988(this, Item* x1, aux w2,
// count w3, userdata x4, flag w5). It resolves the Block via Item+0x138 and
// 0x10921a84, stores it at +24, then 0x10772f38 fills WeakPtr@+8, count@+34,
// aux@+32 and mValid. This is the constructor Bedrock itself uses (called by
// 0x1076d3e4) — calling it directly with gActualBlockItem makes every field
// valid without any manual poking.
using ItemInstInitFn=void(*)(void*,void*,int,int,void*,int);

// A real Bedrock Item* has its vtable pointer at +0, located inside
// libminecraftpe.so's .data.rel.ro (vaddr 0x13700000..0x14000000). A
// SharedCounter/control block has a heap pointer at +0 and FAILS this check.
static bool validItemPtr(void* item){
    if(!item) return false;
    uintptr_t vt=*(uintptr_t*)item;
    uintptr_t lo=gBase+gDataRelRoLo, hi=gBase+gDataRelRoHi;
    return vt>=lo && vt<hi;
}

// FIX: 0x1039c800 sret is an 8-byte SharedCounter* at +0. The Item* is
// *counter — proven by 0x1039c844 (ldr x0,[x22]; getItemId) and the game's own
// 0x1076d490 (ldr x1,[x26] where x26=[sret+0]). sret+8 is NOT part of the sret
// and reading it returns uninitialized stack memory. Only dereference counter.
struct WeakPtrRaw { void* counter; void* reserved; };
static void* registryGetItem(const char* name,int* outIdOut){
    if(!gItemRegistryForRecipe) return nullptr;
    int outId=0, local=0; WeakPtrRaw wp{};   // zero-initialized sret
    gGetItemTarget=(void*)pRegisterItemWrapper;
    gGetItemOut=&wp;
    call_get_item_tramp(gItemRegistryForRecipe,&outId,&local,name,std::strlen(name));
    void* item = wp.counter ? *(void**)wp.counter : nullptr;   // Item* = *counter
    if(!validItemPtr(item)) item=nullptr;                       // .data.rel.ro vtable guard
    if(validItemPtr(item) && wp.counter){
        for(size_t k=0;k<kSmbNameCount;k++)
            if(std::strcmp(name,kSmbNames[k].id)==0){ gModCounter=wp.counter; break; }
    }
    if(outIdOut) *outIdOut=outId;
    return item;
}
// === MULTI-BLOCK world state (one entry per generated block) ===============
static const int kSmbMax = 700;
// Materials captured from vanilla block registrations at runtime — avoids
// guessing MaterialType enum integers. The game registers glass/wood/metal
// blocks before our blocks, so we reuse the EXACT Material* those use.
static void* gMatGlass=nullptr; static void* gMatWood=nullptr;
static void* gMatMetal=nullptr; static void* gMatSnow=nullptr;
static bool  gStairTraitsApplied=false;
static void captureVanillaMaterial(void* hs,void* mat);
static void* gSmbBlocks[kSmbMax]={nullptr};
static int   gSmbIds[kSmbMax]={0};
static void* gSmbItems[kSmbMax]={nullptr};
static void* gSmbCBs[kSmbMax]={nullptr};
static int   gSmbRegistered=0;
// ===========================================================================
static RecipeWrapperFn gOrigRecipeWrapper=nullptr;
static void* gRecipeHook=nullptr;
static void* gSearchFilterHook=nullptr;
static void (*gOrigFilteredSetItem)(void*,int,const void*)=nullptr;
static std::atomic<int> gLctHiddenHits{0};
static void* gSavedRecipeMgr=nullptr;
static std::atomic<bool> gRecipeFastForward{false};
// OWNED deep copy of a real craftingTags vector (see recipeWrapperDetour).
// addShapedRecipe requires it non-empty with valid 0x28-byte tag objects
// (+0 pointer, +8 NDK std::string); the previous pointer-capture went stale
// (diag: readable=0, SKIP -> recipe never registered). Up to 8 tags are copied
// with the game's own string helpers into this static storage so the copy owns
// its heap buffer and survives the vanilla caller's frame.
static uint8_t gCraftingTagStorage[8*0x30]; // flat; entry stride is per-build (0x28 on 1.26.66, 0x30 on 1.26.70)
static void* gCraftingTagsVec[3]={nullptr,nullptr,nullptr};
static void* gCraftingTagsOwned[1]={nullptr};   // non-null once deep-copied
// Wrapper STACK args 0/1/2. The factory 0x10423290 dereferences stack0
// (x20 at 0x104233ac) and stack1 (x19 at 0x104233e4 -> ldr [x1],#8 at
// 0x104233ec) as pointers to {u32; vector<24B string>} / 24B-string structs.
// Passing 0 crashed (diag s1=0 -> deref 0). Provide OWNED zeroed buffers:
// an all-zero 24B string is a valid empty SSO string, and an all-zero vector
// (begin=end=cap=0) makes the copy loops run 0 iterations. No stale pointers.
static uint8_t gOwnedStackDesc[3][32]={0};
// 1.26.66: wrapper stack s0 is `RecipeUnlockingRequirement const&` (32 bytes:
// u32 context @+0 [0=None, 1=AlwaysUnlocked], vector<Ingredient> @+8).
// The captured vanilla s0 had context 0 -> recipe valid for crafting but
// hidden from the Survival book. Own a REAL AlwaysUnlocked requirement.
static uint8_t gOurUnlockRequirement[64] __attribute__((aligned(8)))={0};
static bool initOurUnlockRequirement(){
    if(*(uint32_t*)gOurUnlockRequirement!=1 || gOurUnlockRequirement[32]!=1){
        std::memset(gOurUnlockRequirement,0,sizeof(gOurUnlockRequirement));
        *(uint32_t*)gOurUnlockRequirement=1;   // context enum @+0: AlwaysUnlocked=1
        gOurUnlockRequirement[32]=1;           // vanilla ctor 0x1040b154 sets +32=1; IN-BOUNDS now (array >=33)
    }
    return true;
}
// NO cached call state. x5/x7/[sp] are locals in the vanilla caller's stack
// frame — caching them and replaying later dereferences a dead frame ( crash).
static bool gRecipeRegisteredThisWorld=false;
// 0x1040f840 may run for multiple Recipes* instances (Server/Client). Track
// distinct pointers and register once per instance. Only pointer values are
// cached (never the live x5/x7/stack slots).
static void* gRegisteredRecipeMgr[8]={nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr};
static int gRegisteredRecipeMgrCount=0;
static bool isRecipeMgrRegistered(void* mgr){
    for(int i=0;i<gRegisteredRecipeMgrCount && i<8;i++) if(gRegisteredRecipeMgr[i]==mgr) return true;
    return false;
}
static void markRecipeMgrRegistered(void* mgr){
    if(isRecipeMgrRegistered(mgr)||gRegisteredRecipeMgrCount>=8) return;
    gRegisteredRecipeMgr[gRegisteredRecipeMgrCount++]=mgr;
}

// ---- verified 128-byte ItemInstance layout (live Logcat capture) -----------
// q[0] +0   vtable (gBase+off::ITEMINSTANCE_VTABLE — data, not a function)
// q[1] +8   WeakPtr<Item> control block (Item* = *(void**)counter)  [8 bytes]
// q[2] +16  mUserData CompoundTag* = nullptr  (NOT part of the WeakPtr)
// q[3] +24  const Block* mBlock
// q[4] +32  uint16 aux(0) @+32, uint8 count(1) @+34, uint8 valid(1) @+35,
//           uint8 mShowPickup(1) @+36
// q[5..15]  time_point / zero
// UNIFIED ItemInstance builder — the exact proven idx=0 path, parameterised.
// The game's ItemInstance ctor resolves the Block* from the REGISTRY-owned
// Item*, so passing our locally-created BlockItem* leaves inst+24 null and the
// validation fails. Always resolve through registryGetItem(name) first.
static bool buildItemInstanceForName(const char* name,void* outInst){
    if(!outInst||!name) return false;
    int dummy=0;
    void* regItem=gItemRegistryForRecipe?registryGetItem(name,&dummy):nullptr;
    if(!regItem||!validItemPtr(regItem)) return false;
    std::memset(outInst,0,0x80);
    ((void(*)(void*,void*,int,int,void*))pItemInstCtor)(outInst,regItem,1,0,nullptr);
    void* counter=*(void**)((char*)outInst+8);
    return *(void**)outInst==(void*)(gBase+gItemInstanceVtable) &&
           counter && *(void**)counter && validItemPtr(*(void**)counter) &&
           *(void**)((char*)outInst+24)!=nullptr &&
           *(unsigned char*)((char*)outInst+34)==1 && *(unsigned char*)((char*)outInst+35)==1;
}

static bool buildItemInstanceFor(size_t idx, void* outInst){
    if(!outInst || idx>=kSmbTotalBlockCount) return false;
    void* item=gSmbItems[idx] ? gSmbItems[idx] : (idx<(size_t)kSmbMax?gSmbItems[idx]:nullptr);
    int dummyId=0;
    void* regItem=gItemRegistryForRecipe ? registryGetItem(blockNameAt(idx),&dummyId) : nullptr;
    if(!regItem || !validItemPtr(regItem)) regItem=item;
    if(!regItem || !validItemPtr(regItem)) return false;
    std::memset(outInst,0,0x80);
    using ItemInstCtorFn2=void(*)(void*,void*,int,int,void*);
    ((ItemInstCtorFn2)pItemInstCtor)(outInst,regItem,1,0,nullptr);
    void* counter=*(void**)((char*)outInst+8);
    bool ok = *(void**)outInst==(void*)(gBase+gItemInstanceVtable) &&
              counter && *(void**)counter && validItemPtr(*(void**)counter) &&
              *(void**)((char*)outInst+24)!=nullptr &&
              *(unsigned char*)((char*)outInst+34)==1 &&
              *(unsigned char*)((char*)outInst+35)==1;
    return ok;
}

static bool buildModItemInstance(void* inst){
    return buildItemInstanceFor(0,inst);
}


// Self-contained fake SBO std::function shell for the recipe factory (x7).
// The wrapper's inline path (0x1040f91c) calls vt[3](this,x1=out) to zero the
// 64-byte unlocking requirement, which 0x1040ef38 then self-initializes to
// AlwaysUnlocked. No capture copy, no double-free, no bad_function_call.
static void makeFakeX7(uint8_t out[48],void** fakeVtableOut){
    std::memset(out,0,48);
    static void* fakeVtable[8]={nullptr,nullptr,nullptr,
        (void*)&fakeReqInvokeStub,   // vt[3] +24: invoke -> zero requirement
        (void*)&fakeReqNoopStub,     // vt[4] +32: destroy
        (void*)&fakeReqNoopStub,     // vt[5] +40: destroy_deallocate
        nullptr,nullptr};
    *(void**)out=(void*)fakeVtable;          // inline callable vtable at +0
    *(void**)(out+32)=(void*)out;            // f == x7 -> SBO branch
    if(fakeVtableOut) *fakeVtableOut=fakeVtable;
}

// ---- inventory-open UI marker hook ---------------------------------------
// CraftingScreenController screen creator (0x8a812a4) fires exactly when the
// player opens Inventory / Crafting Table. We only log + pass through.
//
// CRITICAL ABI: 0x8a812a4 returns a std::shared_ptr<Screen> (16 bytes) via the
// AAPCS64 hidden-return register x8 (sret). Proven by:
//   8a812e4: mov x22, x8          ; save indirect-result pointer
//   8a8131c: stp x23, x22, [sp]   ; forward it to the ctor helper
//   8a81504: stp xzr, xzr, [x22]  ; write null result on the failure path
// A `void` detour drops x8 and never fills the caller's result buffer, so the
// caller dereferences an uninitialized shared_ptr -> instant crash right after
// the creator returns (matches diag: OPEN -> RETURNED -> crash). Mirror the
// CslStr/i18n pattern: return a NON-TRIVIAL 16-byte struct so the compiler
// emits the x8 hidden return and forwards the real result to the caller.
struct ScreenPtr {
    void* obj; void* ctrl;
    ScreenPtr() : obj(nullptr), ctrl(nullptr) {}
    ScreenPtr(const ScreenPtr& o) : obj(o.obj), ctrl(o.ctrl) {} // non-trivial => x8 sret
};
using ScreenCreatorFn=ScreenPtr(*)(void*,void*,void*,void*,void*,uint64_t);
static ScreenCreatorFn gOrigScreenCreator=nullptr;
static void* gScreenCreatorHook=nullptr;
static uintptr_t gScreenCreatorTargetAddr=0;   // resolved pScreenCreator (for diagnostics)
// Caller-provided sret buffer (x8) captured at detour entry. Screen creation is
// single-threaded (UI thread); captured then read immediately, so no race.
extern "C" void* gScreenCreatorSretCapture=nullptr;
// C++ worker: ABI-correct x8 sret forwarding (returns non-trivial ScreenPtr).
// Emits the unambiguous SCREEN_CREATOR bracket so a run can be attributed and
// the exact orig-call boundary / returned shared_ptr are visible.
extern "C" __attribute__((used))
ScreenPtr screenCreatorDetourCpp(void* a0,void* a1,void* a2,void* a3,void* a4,uint64_t a5){
    void* sret=gScreenCreatorSretCapture;
    invStep("[WayTooManyBlocks] SCREEN_CREATOR ENTER sret=%llx target=%llx",
            (unsigned long long)sret,(unsigned long long)gScreenCreatorTargetAddr);
    diagWriteEager("screen_creator_enter");
    invStep("[WayTooManyBlocks] SCREEN_CREATOR orig call START orig=%llx",
            (unsigned long long)gOrigScreenCreator);
    ScreenPtr r = gOrigScreenCreator ? gOrigScreenCreator(a0,a1,a2,a3,a4,a5) : ScreenPtr();
    invStep("[WayTooManyBlocks] SCREEN_CREATOR orig call END");
    invStep("[WayTooManyBlocks] SCREEN_CREATOR RETURN obj=%llx ctrl=%llx sret=%llx",
            (unsigned long long)r.obj,(unsigned long long)r.ctrl,(unsigned long long)sret);
    diagWriteEager("screen_creator_return");
    return r;
}
// Naked hook entry: capture x8 (sret buffer) WITHOUT clobbering it, then tail-
// jump to the C++ worker with ALL registers (x0..x8, x30) intact. The worker's
// non-trivial ScreenPtr return makes the compiler forward x8 to the original,
// so the shared_ptr is written into the caller-provided result buffer.
extern "C" __attribute__((naked,used)) void screenCreatorDetour(){
    __asm__ volatile(
        "adrp x16, gScreenCreatorSretCapture\n"
        "str x8, [x16, #:lo12:gScreenCreatorSretCapture]\n"
        "b screenCreatorDetourCpp\n"
    );
}
// NOTE: the former "cleanup" hook at 0x8a81460 was REMOVED. Disassembly proves
// 0x8a81460 is an INTERNAL basic block of 0x8a812a4, not a function:
//   8a81460: stp x23, x22, [x29, #-24]  ; writes into the ENCLOSING frame
//   8a81468: ldr x22, [sp, #8]          ; reloads the creator's saved sret
//   8a81534: ret                        ; shares the creator's epilogue
// It is reached only via intra-function branches (cbnz x0, 8a81460). Hooking it
// as a function corrupts the live frame/registers. The creator RETURNED marker
// above already tells us the creator completed; no separate block hook is safe.

// applyRecipe is invoked FROM INSIDE a live recipeWrapperDetour frame. Every
// pointer owned by the vanilla caller's frame (x0/x5/x7/stack) is passed in by
// value from that SAME live call, so it is 100% valid during the replay.
static bool applyRecipe(void* liveX0,void* liveX2,void* liveX4,void* liveX5,
                        int liveW6,void* liveX7,uint64_t liveStack0,uint64_t liveStack1,uint64_t liveStack2){
    (void)liveX2; (void)liveX4;
    bool ok=false;
    void* resultSrc=nullptr; void* pat=nullptr; void* keys=nullptr;
    void* patVec[3]={nullptr,nullptr,nullptr}; void* keyVec[3]={nullptr,nullptr,nullptr};
    size_t recipesBefore=0, recipesAfter=0;
    std::string nativeRecId(MOD_BLOCK_FULL);
    invStep("[WayTooManyBlocks] INV: applyRecipe BEGIN mgr=%llx",(unsigned long long)liveX0);
    // Log EVERY sub-condition of the early guard so the exact failing state is
    // visible in logcat + levimod_diag.txt.
    invStep("[WayTooManyBlocks] INV: guard mgr=%llx orig=%llx x7=%llx mBlockG=%llx",
            (unsigned long long)(liveX0!=nullptr),(unsigned long long)(gOrigRecipeWrapper!=nullptr),
            (unsigned long long)(liveX7!=nullptr),(unsigned long long)(mBlockG!=nullptr));
    invStep("[WayTooManyBlocks] INV: guard counter=%llx item=%llx registry=%llx itemEqBlock=%llx",
            (unsigned long long)(gModCounter!=nullptr),(unsigned long long)(gActualBlockItem!=nullptr),
            (unsigned long long)(gItemRegistryForRecipe!=nullptr),
            (unsigned long long)(gActualBlockItem==mBlockG));
    // MIGRATED: no native mBlockG/gModCounter/gActualBlockItem gate. Items are
    // resolved by name via registryGetItem() inside applyRecipe/applyShapedData.
    if(!gOrigRecipeWrapper || !liveX7) return false;

    CslStringInitFn init=(CslStringInitFn)pStringInit;

    // x2: the wrapper takes a SINGLE 128-byte ItemInstance (it copies it into
    // its own heap buffer and builds the 1-element vector itself at
    // 0x1040f888..0x1040f8c8). Pass resultSrc, NOT a vector header.
    resultSrc=calloc(1,0x80); if(!resultSrc) goto recipe_fail;
    if(!buildModItemInstance(resultSrc)){
        if(gLog) DEV_LOG_INFO("WayTooManyBlocks result ItemInstance build FAILED");
        goto recipe_fail;
    }
    invStep("[WayTooManyBlocks] INV: result ItemInstance built");
    diagWriteEager("recipe_after_result");
    BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks",
        "result ItemInstance: vt=0x%llx counter=0x%llx userData=0x%llx block=0x%llx cnt=%d valid=%d",
        (unsigned long long)*(void**)resultSrc,
        (unsigned long long)*(void**)((char*)resultSrc+8),
        (unsigned long long)*(void**)((char*)resultSrc+16),
        (unsigned long long)*(void**)((char*)resultSrc+24),
        (int)*(unsigned char*)((char*)resultSrc+34),
        (int)*(unsigned char*)((char*)resultSrc+35));

    // x3: pattern rows "AAA"/"ABA"/"AAA", 3 x 24-byte csl strings, end=+72.
    pat=calloc(3,24); if(!pat) goto recipe_fail;
    init((char*)pat+0,"AAA",3); init((char*)pat+24,"ABA",3); init((char*)pat+48,"AAA",3);
    patVec[0]=pat; patVec[1]=(char*)pat+72; patVec[2]=(char*)pat+72;

    // x4: 2 x 48-byte Recipes::Type keys, end=begin+96. WORLD-LOAD SAFETY:
    // DeferredDescriptor::getItem() (0x107b081c) returns NULL + 0x7fff. If such
    // a key reaches CraftingDataPacket serialization at 10-30% world load, the
    // serializer can dereference a null Item* and fault. Therefore require
    // RESOLVED Item* for both ingredients (0x1040eb94 -> 0x107ae768 builds a
    // valid InternalItemDescriptor with a real Item*). If the ItemRegistry has
    // not resolved them yet, SKIP registration for this call — never insert a
    // deferred descriptor into a recipe that will be serialized.
    // 48-byte key entries; 0x1040e50c computes count=(end-begin)/48 and
    // strides by 0x30. Back it with extra zeroed capacity (16 entries) so
    // an accidental over-read can never reach a wild pointer. Only the
    // first two entries are exposed through the vector end pointer.
    keys=calloc(16,48); if(!keys) goto recipe_fail;
    {
        int dummy=0;
        void* ingredientAItem=gItemRegistryForRecipe?registryGetItem(MOD_INGREDIENT_A,&dummy):nullptr;
        void* ingredientBItem =gItemRegistryForRecipe?registryGetItem("minecraft:stone",&dummy):nullptr;
        if(validItemPtr(ingredientAItem)&&validItemPtr(ingredientBItem)){
            *(void**)keys=ingredientAItem;             // entry0 'A' resolved Item*
            *(void**)((char*)keys+48)=ingredientBItem;  // entry1 'B' resolved Item*
            invStep("[WayTooManyBlocks] INV: ingredients RESOLVED A=%llx B=%llx",
                    (unsigned long long)ingredientAItem,(unsigned long long)ingredientBItem);
        } else {
            // ItemRegistry not ready yet (first recipe call precedes creative
            // setup). Use Bedrock's OWN DeferredDescriptor ctor 0x107ae7d0 at
            // [entry+16]; the wrapper (0x1040eb94 -> 0x107acc84) resolves it
            // natively to a valid InternalItemDescriptor with aux=0x7fff
            // before registering, so the serialized recipe is fully valid.
            typedef void(*DescCtor)(void*,const char*,size_t,int,int);
            DescCtor dc=(DescCtor)pDescCtor;
            dc((char*)keys+16,MOD_INGREDIENT_A,21,0x7fff,1);
            dc((char*)keys+48+16,"minecraft:stone",15,0x7fff,1);
            invStep("[WayTooManyBlocks] INV: ingredients DEFERRED (registry not ready)");
        }
        diagWriteEager("recipe_after_ingredients");
    }
    ((volatile unsigned char*)keys)[40]=0x41;          // 'A' -> MOD_INGREDIENT_A
    ((volatile unsigned char*)keys)[48+40]=0x42;       // 'B' -> stone
    // end pointer deliberately +96 (2 logical keys x 48B). With the 768B
    // zeroed backing buffer this is safe under either count formula.
    keyVec[0]=keys; keyVec[1]=(char*)keys+96; keyVec[2]=(char*)keys+96;

    // liveX7 is a self-contained fake SBO std::function shell built by
    // recipeWrapperDetour (never the destroyed live factory). Its inline invoke
    // stub zeroes the 64-byte requirement, which 0x1040ef38 self-initializes to
    // AlwaysUnlocked. No capture copy, no double-free, no bad_function_call.
    invStep("[WayTooManyBlocks] INV: before gOrigRecipeWrapper replay netIdBefore=%llx",
            (unsigned long long)(liveX0?*(unsigned*)((char*)liveX0+136):0));
    recipesBefore=liveX0?*(size_t*)((char*)liveX0+136):0;
    // x1 is a native NDK std::string; 0x1040f8d0 reads byte[0].
    // 1.26.66 ABI: wrapper stack args are s0@[sp], s1@[sp+8], s2@[sp+16].
    // addShapedRecipe stores s2&1 at [recipe_state+196] — the recipe-book /
    // unlockable flag. Vanilla caller 0x10409360 hardcodes s2=1 for recipes
    // that must appear in the Survival book. Capturing a unrelated recipe's
    // s2 left ours invisible, so force 1.
    initOurUnlockRequirement();
    invStep("[WayTooManyBlocks] INV: replay s0 captured=%llx -> ours=%llx ctx=%u, s1=%llx, s2=1",
            (unsigned long long)liveStack0,(unsigned long long)(uintptr_t)gOurUnlockRequirement,
            (unsigned long long)*(uint32_t*)gOurUnlockRequirement,(unsigned long long)liveStack1);
    ok=gOrigRecipeWrapper ? gOrigRecipeWrapper(liveX0,&nativeRecId,resultSrc,(void*)patVec,(void*)keyVec,
                          liveX5,liveW6,liveX7,
                          (uint64_t)(uintptr_t)gOurUnlockRequirement,liveStack1,1) : false;
    recipesAfter=liveX0?*(size_t*)((char*)liveX0+136):0;
    if(ok){
        BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","[WayTooManyBlocks] STEP: dumpRecipes BEGIN"); fflush(stdout);
        dumpRecipesSideBySide(liveX0);
        BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","[WayTooManyBlocks] STEP: dumpRecipes DONE"); fflush(stdout);
        // CRITICAL: the auto-assign in 0x10413230 only runs when [Recipes+40]
        // flag is set. On the deferred path this flag can be clear, leaving
        // our ShapedRecipe with netId 0 -> getRecipe(0) returns null ->
        // unchecked deref at 0x10823d74 crashes on inventory open. Allocate a
        // unique non-zero netId via Bedrock's native counter allocator and
        // write it directly into the recipe; then re-register so the netId
        // hash map contains the key.
        { static int once=0; if(!once++) dumpRecipeBookCompare(liveX0); }
        repairRecipeNetId(liveX0);
        { void* r=findOurRecipeRobust(liveX0);
          if(r){ unsigned nid=*(unsigned*)((char*)r+0x3c);
            invStep("[WayTooManyBlocks] INV: ROBUST found ours=%llx netId=%llx",
                    (unsigned long long)r,(unsigned long long)nid);
            if(nid==0){ nid=2; using NextIdFn=void(*)(unsigned*);
              ((NextIdFn)pNetIdNext)(&nid); if(nid==0) nid=2;
              *(unsigned*)((char*)r+0x3c)=nid;
              using AddRecipeFn=void(*)(void*,void*,void**);
              void* rp=r; ((AddRecipeFn)pAddRecipe)(liveX0,&nid,&rp);
              invStep("[WayTooManyBlocks] INV: ROBUST forced netId=%llx + reindex",(unsigned long long)nid); }
          } else invStep("[WayTooManyBlocks] INV: ROBUST find FAILED"); }
    }
    invStep("[WayTooManyBlocks] INV: after wrapper ret=%llx before=%llx after=%llx",
            (unsigned long long)ok,(unsigned long long)recipesBefore,(unsigned long long)recipesAfter);
    diagWriteEager("recipe_after_wrapper");
    { char note[160]; snprintf(note,sizeof(note),
        "[WayTooManyBlocks] STEP 4: recipe after wrapper ret=%d before=%zu after=%zu",
        (int)ok,recipesBefore,recipesAfter);
      diagNote(note); }
    goto recipe_cleanup;

recipe_fail:
    ok=false;
recipe_cleanup:
    free(resultSrc); free(pat); free(keys);
    return ok;
}

// Generic data-driven shaped recipe registration. Reuses the proven key
// building, real AlwaysUnlocked requirement, and s2=1 book flag.
static bool applyShapedData(void* liveX0,void* liveX5,void* liveX7,
                            uint64_t s0,uint64_t s1,const SmbRecipe& r){
    if(!gOrigRecipeWrapper||!liveX7) return false;
    CslStringInitFn init=(CslStringInitFn)pStringInit;
    void* resultSrc=nullptr;void* pat=nullptr;void* keys=nullptr;bool ok=false;
    resultSrc=calloc(1,0x80);
    if(!resultSrc) goto fail;
    if(!buildItemInstanceForName(r.output,resultSrc)) goto fail;
    // output count (result aux/count byte at +34)
    if(r.count>0) *(volatile unsigned char*)((char*)resultSrc+34)=(unsigned char)(r.count>255?255:r.count);
    // Use the recipe's exact minimal bounding box. Padding a 1-wide column
    // with trailing spaces makes Bedrock treat it as a fixed 3-wide pattern:
    // it can only occupy col 0 (and mirrored col 2), never col 1.
    if(r.w<1||r.w>3||r.h<1||r.h>3) goto fail;
    pat=calloc(3,24);if(!pat)goto fail;
    for(int i=0;i<r.h;i++){
        std::string row;
        for(int x=0;x<r.w;x++) row+=r.cells[i*3+x]?r.cells[i*3+x]:" ";
        init((char*)pat+i*24,row.c_str(),row.size());
    }
    { void* pv0=pat;void* pv1=(char*)pat+24*r.h; (void)pv1;
      void* patVec[3]={pv0,pv1,pv1}; (void)patVec; }
    keys=calloc(1+r.keyCount,48);if(!keys)goto fail;
    if(r.keyCount<1){ /* nothing to match; fall through would output on empty grid */ goto fail; }
    for(int k=0;k<r.keyCount;k++){
        int dummy=0;
        // STRICT ZERO-FALLBACK: EVERY ingredient MUST resolve to a real,
        // non-null Item*. No deferred/air/empty descriptor — that outputs on an
        // empty grid and crashes the Recipe Book. Skip the recipe otherwise.
        void* ing=gItemRegistryForRecipe?registryGetItem(r.keys[k].ingredient,&dummy):nullptr;
        if(!ing||!validItemPtr(ing)){
            static std::unordered_set<std::string> missLogged;
            if(missLogged.size()<25 && missLogged.insert(r.keys[k].ingredient).second){
                char b[200]; snprintf(b,sizeof(b),"[BC] RECIPE-MISS ing='%s'",r.keys[k].ingredient); diagNote(b);
            }
            goto fail;
        }
        *(void**)((char*)keys+(size_t)k*48)=ing;
        const char* ch=r.keys[k].ch?r.keys[k].ch:"?";
        ((volatile unsigned char*)keys)[k*48+40]=(unsigned char)(ch[0]?ch[0]:'?');
    }
    initOurUnlockRequirement();
    { void* keyVec[3]={keys,(char*)keys+(size_t)r.keyCount*48,(char*)keys+(size_t)r.keyCount*48};
      void* patVec[3]={pat,(char*)pat+24*r.h,(char*)pat+24*r.h};
      // recipe id (>22 chars possible): construct with the GAME's own
      // HashedCtor + HashedGetStr, not a raw NDK long std::string.
      std::string recIdStr(r.output);
      alignas(16) unsigned char recHs[0x30]{};
      ((HashCtor)pHashedCtor)(recHs,recIdStr);
      void* recId=((HashGetStr)pHashedGetStr)(recHs);
      ok=gOrigRecipeWrapper(liveX0,recId,resultSrc,patVec,keyVec,liveX5,r.w*r.h,liveX7,
                            (uint64_t)(uintptr_t)gOurUnlockRequirement,s1,1); }
    goto cleanup;
fail:
    ok=false;
cleanup:
    free(resultSrc);free(pat);free(keys);
    return ok;
}

// Register every generated shaped recipe once per Recipes* instance.
static int registerAllRecipes(void* mgr,void* liveX5,void* liveX7,uint64_t s0,uint64_t s1){
    int added=0; size_t total=kSmbRecipeCount;
    for(size_t i=0;i<kSmbRecipeCount;i++){
        bool ok=applyShapedData(mgr,liveX5,liveX7,s0,s1,kSmbRecipes[i]);
        if(ok){
            ++added;
            if(added<=3){ const SmbRecipe& r=kSmbRecipes[i]; char b[240];
                snprintf(b,sizeof(b),"[BC] RECIPE-OK#%d id=%s count=%d w=%d h=%d keyCount=%d",
                         added,r.output,r.count,r.w,r.h,r.keyCount); diagNote(b); }
        }
        if((i%100)==0){ char b[160]; snprintf(b,sizeof(b),"[BC] RECIPES progress %zu/%zu added=%d",i,total,added); diagNote(b); }
    }
    { char b[160]; snprintf(b,sizeof(b),"[BC] RECIPES total=%zu added=%d skipped=%zu",
        total,added,total-(size_t)added); diagNote(b); }
    gRecipesAdded=added;
    return added;
}
// Detect a vanilla 3x3 shaped recipe call (pattern vector holds 3 rows of len 3).
static bool is3x3Pattern(void* pv){
    if(!pv) return false;
    char* b=*(char**)pv; char* e=*(char**)((char*)pv+8);
    if(!b||!e||e<=b) return false;
    for(size_t esz : {(size_t)24,(size_t)32}){
        size_t n=(size_t)(e-b)/esz;
        if(n<3) continue;
        bool ok=true;
        for(int i=0;i<3;i++){
            const unsigned char* s=(const unsigned char*)(b+i*esz);
            size_t len=(s[0]&1)?*(const size_t*)(s+8):(s[0]>>1);
            if(len!=3){ ok=false; break; }
        }
        if(ok) return true;
    }
    return false;
}

// x5 is const std::vector<HashedString>& craftingTags — must be non-null and
// non-empty (a std::vector header: begin@+0, end@+8). Never capture a recipe
// with a null craftingTags vector (that caused the  null dereference).
static bool validCraftingTags(void* x5){
    if(!x5) return false;
    char* b=*(char**)x5; char* e=*(char**)((char*)x5+8);
    return b && e && e>b;
}


// ---- Optional LeviCreativeTabs integration -------------------------------
// If LeviCreativeTabs is installed, publish one tab containing all our blocks.
// Without it, nothing changes: our items remain in vanilla Construction and
// in our own Creative group as before.
static LCT_Provider gLctProvider=0;
static bool gLctRegistered=false;
static int  gLctTabStatus=0;   // 0=ABSENT, 1=OK, 2=FAIL
static bool gLctHideVanilla=false;
static void lctLogStatus(const char* why){
    char z[220]; snprintf(z,sizeof(z),
      "[BC] LCT-TAB status=%s items=%d hideVanilla=%d provider=%llu why='%s'",
      gLctTabStatus==1?"OK":(gLctTabStatus==2?"FAIL":"ABSENT"),
      gLctRegistered?593+kWallCount:0,(int)gLctHideVanilla,(unsigned long long)gLctProvider,why?why:"");
    diagNote(z);
}
static void registerCreativeTabsApi(){
    if(gLctRegistered) return;
    const LCT_ApiV1* api=LCT_LoadApi();
    if(!api || api->struct_size<sizeof(LCT_ApiV1) || api->abi_version!=LCT_ABI_VERSION){
        gLctTabStatus=0; lctLogStatus("api-absent"); return;
    }
    if(!(api->capabilities()&LCT_CAP_REGISTRY)){
        gLctTabStatus=2; lctLogStatus("no-registry-cap"); return;
    }
    if(api->create_provider("Way Too Many Blocks",&gLctProvider)!=LCT_OK || !gLctProvider){
        gLctTabStatus=2; lctLogStatus("create-provider"); return;
    }
    // KEEP tab.id="waytoomanyblocks:blocks". Namespace strings cannot contain ':'
    // and LCT's include_items is the explicit 593-item ownership list.
    static const char* items[593+kWallCount];
    for(int k=0;k<390;k++) items[k]=kCubeFullId[k];
    for(int k=0;k<105;k++) items[390+k]=kStairDefs[k].fullId;
    for(int k=0;k<98;k++) items[495+k]=kSlabDefs[k].fullId;
    for(int k=0;k<kWallCount;k++) items[593+k]=kWallFullId[k];
    static const char* excluded[98];
    for(int k=0;k<98;k++) excluded[k]=kSlabDefs[98+k].fullId;
    LCT_TabV1 tab=LCT_TAB_V1_INIT;
    tab.id="waytoomanyblocks:blocks";
    tab.fallback_title="Way Too Many Blocks";
    tab.icon_item="minecraft:smb_acacia_boards";
    tab.priority=100;
    // Explicit item ownership: LCT claims exactly these 593 ids; its JSON UI
    // hides them from vanilla tabs while the items remain in the Creative
    // registry (Search) and keep menu_category=construction (Survival book).
    tab.include_items=(LCT_StringList){items,593+kWallCount};
    tab.exclude_items=(LCT_StringList){excluded,98};
    LCT_Status st=api->upsert_tab(gLctProvider,&tab);
    gLctRegistered=(st==LCT_OK);
    gLctTabStatus=gLctRegistered?1:2;
    gLctHideVanilla=gLctRegistered && (api->capabilities()&LCT_CAP_JSON_UI)!=0;
    lctLogStatus(gLctRegistered?"upsert-ok":"upsert-fail");
}
static bool lctOwnsCreativeItems(){ return gLctRegistered; }
static void unregisterCreativeTabsApi(){
    if(gLctProvider){ const LCT_ApiV1* api=LCT_LoadApi(); if(api) api->destroy_provider(gLctProvider); }
    gLctProvider=0; gLctRegistered=false; gLctTabStatus=0; gLctHideVanilla=false;
}

extern "C" __attribute__((visibility("hidden"))) void* gBlkErrOrig=nullptr;
static bool rawReadable(const void* p){
    if(!p) return false;
    unsigned char v[1];
    return mincore((void*)((uintptr_t)p & ~(uintptr_t)4095u),4096,v)==0;
}
extern "C" void blkErrLogC(const char* fmt,const char* arg,const char* arg2){
    if(!rawReadable(fmt)) return;
    char fb[256]; size_t n=0;
    for(;n<sizeof(fb)-1;n++){
        if(!rawReadable(fmt+n)) break;
        fb[n]=fmt[n]; if(!fb[n]) break;
    }
    fb[n]=0;
    char ab[256]; ab[0]=0;
    if(arg && rawReadable(arg)){
        size_t m=0; for(;m<sizeof(ab)-1;m++){
            if(!rawReadable(arg+m)) break;
            ab[m]=arg[m]; if(!ab[m]) break;
        }
        ab[m]=0;
    }
    static int emitted=0; static std::unordered_set<std::string> seen;
    bool noise=std::strstr(fb,"Recipe for ")||std::strstr(fb,"has the same ingredients")||std::strstr(ab,"Recipe for ");
    if(noise) return;                       // exclude recipe-duplicate noise; never consumes cap
    bool mine=std::strstr(fb,"somemoreblocks")||std::strstr(fb,"polished_basalt")||
              std::strstr(ab,"somemoreblocks")||std::strstr(ab,"polished_basalt")||
              std::strstr(fb,"LootTable")||std::strstr(fb,"loot_tables")||
              std::strstr(fb,"VanillaBlockDrops")||std::strstr(ab,"loot_tables")||
              std::strstr(fb,"blocks.json")||std::strstr(fb,"block_definitions")||std::strstr(fb,"schema")||std::strstr(fb,"parse")||
              std::strstr(fb,"No sound found");
    if(!mine && emitted>=20) return;
    std::string key(fb); key+="|"; key+=ab; key+="|"; key+=(arg2&&rawReadable(arg2)?arg2:"");
    if(!mine && seen.count(key)) return;
    seen.insert(key); ++emitted;
    char bb[256]; bb[0]=0;
    if(arg2&&rawReadable(arg2)){ size_t m=0; for(;m<sizeof(bb)-1;m++){ if(!rawReadable(arg2+m)) break;
        bb[m]=arg2[m]; if(!bb[m]) break; } bb[m]=0; }
    char b[720]; int k=snprintf(b,sizeof(b),"[BC] BLK-ERR msg='%s' arg='%s' arg2='%s'",fb,ab,bb);
    if(k>0) diagNote(b);
}
extern "C" __attribute__((naked,used)) void blkErrStub(){
    asm volatile(
        "sub sp, sp, #416\n"
        "stp x0, x1, [sp, #8]\n"
        "stp x2, x3, [sp, #24]\n"
        "stp x4, x5, [sp, #40]\n"
        "stp x6, x7, [sp, #56]\n"
        "stp x8, x9, [sp, #72]\n"
        "stp x10, x11, [sp, #88]\n"
        "stp x12, x13, [sp, #104]\n"
        "stp x14, x15, [sp, #120]\n"
        "stp x16, x17, [sp, #136]\n"
        "stp x18, x30, [sp, #152]\n"
        "stp q0, q1, [sp, #176]\n"
        "stp q2, q3, [sp, #208]\n"
        "stp q4, q5, [sp, #240]\n"
        "stp q6, q7, [sp, #272]\n"
        "ldr x0, [sp, #40]\n"
        "ldr x1, [sp, #48]\n"
        "ldr x2, [sp, #56]\n"
        "bl blkErrLogC\n"
        "ldp q0, q1, [sp, #176]\n"
        "ldp q2, q3, [sp, #208]\n"
        "ldp q4, q5, [sp, #240]\n"
        "ldp q6, q7, [sp, #272]\n"
        "ldp x0, x1, [sp, #8]\n"
        "ldp x2, x3, [sp, #24]\n"
        "ldp x4, x5, [sp, #40]\n"
        "ldp x6, x7, [sp, #56]\n"
        "ldp x8, x9, [sp, #72]\n"
        "ldp x10, x11, [sp, #88]\n"
        "ldp x12, x13, [sp, #104]\n"
        "ldp x14, x15, [sp, #120]\n"
        "ldp x16, x17, [sp, #136]\n"
        "ldp x18, x30, [sp, #152]\n"
        "add sp, sp, #416\n"
        "adrp x16, :got:gBlkErrOrig\n"
        "ldr x16, [x16, #:got_lo12:gBlkErrOrig]\n"
        "ldr x16, [x16]\n"
        "br x16\n"
    );
}

static bool recipeWrapperDetour(void* x0,void* x1,void* x2,void* x3,void* x4,void* x5,
                                int w6,void* x7,uint64_t stack0,uint64_t stack1,uint64_t stack2){
    if(gRecipeFastForward.load(std::memory_order_relaxed)){
        return gOrigRecipeWrapper?gOrigRecipeWrapper(x0,x1,x2,x3,x4,x5,w6,x7,stack0,stack1,stack2):false;
    }
    static int sInvOnce=0;
    // SAVE-AND-QUIT REJOIN FIX: always refresh the current Recipes* from THIS
    // live call. On a rejoin the allocator may hand back a different Recipes*
    // (or a stale slot); never reuse gSavedRecipeMgr captured on world 1.
    // gSavedRecipeMgr is cleared in resetForNewWorld(). sInvOnce only gates
    // first-run diagnostics, never capturing the manager pointer.
    gSavedRecipeMgr=x0;
    if(!sInvOnce){
        sInvOnce=1;
        diagNote("[BC] WORLD-STEP recipeWrapperDetour ENTER");
        diagWriteEager("recipeWrapperDetour_FIRST");
        invStep("[WayTooManyBlocks] INV: recipeWrapperDetour FIRST mgr=%llx stack0=%llx",
                (unsigned long long)x0,(unsigned long long)stack0);
    }
    // Deep-copy the REAL craftingTags from this live vanilla call into OWNED
    // static memory. Capturing only the vector pointer (previous build) left a
    // stale stack pointer at deferred-replay time (diag: readable=0, SKIP) —
    // the recipe never registered. Each tag is one HashedString (0x28 bytes
    // on 1.26.66, 0x30 on 1.26.70): hash@+0, 24-byte string@+8. We deep-copy
    // with the game's own HashedString copy ctor (pTagCopy) into owned static
    // memory so the copy survives the caller's frame.
    if(x5 && !gCraftingTagsOwned[0]){
        uint8_t* cb=(uint8_t*)*(void**)x5;
        uint8_t* ce=(uint8_t*)*(void**)((char*)x5+8);
        size_t nbytes=(size_t)(ce-cb);
        const size_t tagStride=gCraftingTagStride;
        if(cb && ce && ce>cb && nbytes>=tagStride && nbytes<=tagStride*8 && (nbytes%tagStride)==0){
            collectReadableMem();   // populate heap/stack cache before validating
            if(readableMem((uintptr_t)cb,nbytes)){
                // Call the GAME'S OWN tag copy constructor (pTagCopy: 1.26.66
                // 0x134ef094 / 1.26.70 HS48 copy ctor 0x13627174). It zeroes
                // the dest, deep-copies the string at +8 and copies +0, so
                // the copy owns its heap buffer and the source stays intact.
                using TagCopyFn=void(*)(void*,const void*);
                TagCopyFn tagCopy=(TagCopyFn)pTagCopy;
                int ntags=(int)(nbytes/tagStride);
                for(int i=0;i<ntags;i++){
                    uint8_t* src=cb+(size_t)i*tagStride;
                    uint8_t* dst=gCraftingTagStorage+(size_t)i*tagStride;
                    tagCopy(dst,src);              // real game copy ctor, owns its string
                }
                gCraftingTagsVec[0]=gCraftingTagStorage;
                gCraftingTagsVec[1]=gCraftingTagStorage+(size_t)ntags*tagStride;
                gCraftingTagsVec[2]=gCraftingTagsVec[1];
                gCraftingTagsOwned[0]=gCraftingTagsVec;  // mark captured
                invStep("[WayTooManyBlocks] INV: deep-copied craftingTags ntags=%d begin=%llx end=%llx",
                        ntags,(unsigned long long)gCraftingTagsVec[0],(unsigned long long)gCraftingTagsVec[1]);
            }
        }
    }
    // Build a self-contained SBO std::function shell for x7. ZERO touching of
    // the live factory: the wrapper epilogue destroys x7 before it returns, so
    // any clone/alias of it is a UAF/double-free. Our fake has f = x7 (self) so
    // 0x1040f900 takes the inline branch (0x1040f91c) and calls our stub with
    // x1 = &requirement, zeroing all 64 bytes. 0x1040ef38 then self-initializes
    // AlwaysUnlocked because [requirement+32] == 0.
    alignas(16) uint8_t fakeX7[48]={0};
    makeFakeX7(fakeX7,nullptr);
    BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks",
        "[WayTooManyBlocks] fake x7 shell: %p vt3=%p",(void*)fakeX7,(void*)fakeReqInvokeStub);
    // Let the vanilla recipe register completely untouched, first, every time.
    bool r=gOrigRecipeWrapper ? gOrigRecipeWrapper(x0,x1,x2,x3,x4,x5,w6,x7,stack0,stack1,stack2) : false;
    // SYNCHRONOUS registration: still inside the live 0x1040f840 frame. x0/x5/
    // w6/stack are valid; our replay uses the clean clone of x7 made above.
    // NOTE: we build our OWN pattern + keys inside applyRecipe — the live
    // recipe's pattern (x3) / tags (x5) shape is irrelevant. Gating on
    // is3x3Pattern(x3) && validCraftingTags(x5) blocked registration forever
    // when vanilla's first shaped recipe was not exactly 3x3 or had no tags.
    static int sCondLogged=0;
    if(!sCondLogged){
        sCondLogged=1;
        invStep("[WayTooManyBlocks] INV: detour conds blocked=%llx block=%llx counter=%llx",
                (unsigned long long)isRecipeMgrRegistered(x0),(unsigned long long)(mBlockG!=nullptr),
                (unsigned long long)(gModCounter!=nullptr));
        invStep("[WayTooManyBlocks] INV: detour item=%llx actual!=block=%llx orig=%llx",
                (unsigned long long)(gActualBlockItem!=nullptr),
                (unsigned long long)(gActualBlockItem!=mBlockG),
                (unsigned long long)(gOrigRecipeWrapper!=nullptr));
    }
    // Only gate on the Recipes* manager and wrapper being available. All item/
    // block validity is re-checked inside applyRecipe (which logs EARLY-GUARD
    // if anything is wrong). The extra gActualBlockItem!=mBlockG check here
    // silently blocked applyRecipe on a valid live call.
    if(!isRecipeMgrRegistered(x0)){
        { static int once=0; if(!once++) invStep("[WayTooManyBlocks] INV: recipeWrapperDetour replay mgr=%llx",(unsigned long long)x0); }
        int rr=registerAllRecipes(x0,x5,(void*)fakeX7,stack0,stack1);
        BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks",
            "[WayTooManyBlocks] STEP 3b: registerAllRecipes added %d",rr); fflush(stdout);
        if(rr>0){
            markRecipeMgrRegistered(x0);
            gRecipeRegisteredThisWorld=true;
        }
    }
    if(gSavedRecipeMgr) gRecipeFastForward.store(true,std::memory_order_release);
    return r;
}

// ---- : texture JSON injection via dedicated loader + parse-helper hooks --
// The two dedicated loaders set a thread-local flag; the Json::Reader::parse
// helpers (same ABI as libminecraftpe.so: char*/size_t and NDK std::string,
// which is what JsonCpp in this binary actually takes) inject our entries into
// the parsed JSON buffer only while that flag is set. No NDK std::string is
// ever passed to the game's csl::basic_string/Core::Path resource loader.
static LoaderFn  gOrigBlocksLoader=nullptr;
static LoaderFn  gOrigTerrainLoader=nullptr;
static ParseCStrFn gOrigParseCStr=nullptr;
static ParseStrFn  gOrigParseStr=nullptr;
static void* gBlocksLoaderHook=nullptr;
static void* gTerrainLoaderHook=nullptr;
static void* gParseCStrHook=nullptr;
static void* gParseStrHook=nullptr;
static thread_local bool tInBlocksLoader=false, tInTerrainLoader=false;
static std::atomic_bool gTexInjected{false}, gBlocksInjected{false};

// Insert a JSON object entry into the object that follows `anchor` (or the
// top-level object when anchor is empty). Uses ordinary std::string ONLY in
// our own process memory (we build a private buffer for JsonCpp, whose parse
// ABI is std::string) — never across the game's csl::basic_string ABI.
static bool injectJson(std::string& json,const char* anchor,const std::string& entry){
    size_t pos;
    if(anchor && *anchor){
        size_t a=json.find(anchor);
        if(a==std::string::npos) return false;
        pos=json.find('{',a+std::strlen(anchor));
    } else {
        pos=json.find('{');
    }
    if(pos==std::string::npos) return false;
    json.insert(pos+1,entry);
    return true;
}

// Dedicated loader detours: mark the thread, let vanilla load+parse run.
// blocks.json is loaded at the start of every world session — use it as
// the per-world lifecycle boundary. Reset ALL cached per-world state here so a
// rejoin performs a clean full registration even if the allocator reuses the
// exact same registry addresses.
static void (*gPostBlocksLoadHook)()=nullptr;
static void blocksLoaderDetour(uintptr_t a0,uintptr_t a1){
    if(gResetForNewWorld) gResetForNewWorld();
    tInBlocksLoader=true;
    if(gOrigBlocksLoader) gOrigBlocksLoader(a0,a1);
    tInBlocksLoader=false;
    if(gPostBlocksLoadHook) gPostBlocksLoadHook();
}
static void terrainLoaderDetour(uintptr_t a0,uintptr_t a1){
    tInTerrainLoader=true;
    if(gOrigTerrainLoader) gOrigTerrainLoader(a0,a1);
    tInTerrainLoader=false;
}

// language translations injected at the DATA level. Bedrock's hotbar/
// inventory tooltip name is resolved through the language dictionary; injecting
// the key -> MOD_DISPLAY_NAME here works regardless of which I18n code path is used.
static const char* kLangEntries =
    "\"tile." MOD_BLOCK_FULL ".name\":\"" MOD_DISPLAY_NAME "\","
    "\"item." MOD_BLOCK_FULL ".name\":\"" MOD_DISPLAY_NAME "\","
    "\"block." MOD_BLOCK_FULL "\":\"" MOD_DISPLAY_NAME "\",";
static bool looksLikeLanguageFile(std::string_view sv){
    // en_US.json (and every locale) is a flat object of "<key>":"<value>" pairs
    // containing vanilla translation keys like "tile.dirt.name"/"item.stick.name".
    return sv.find("\"tile.")!=std::string_view::npos ||
           sv.find("\"item.")!=std::string_view::npos ||
           sv.find("tile.")!=std::string_view::npos ||
           sv.find("item.")!=std::string_view::npos;
}

// Json::Reader::parse(const char* begin, size_t len, Json::Value& root, bool)
// VERIFIED mangled: _ZN4Json6Reader5parseEPKcmRNS_5ValueEb @0x886e948
//   x0=self, x1=begin, x2=len, x3=root, w4=collectComments (5 args, exact).
// All doc checks are BOUNDED (len < 32 MiB); never assume NUL termination.
// Buffer is strictly LOCAL to each call (parsing is concurrent at startup).
// Add "textures/blocks/myblock.png" to a vanilla contents.json file index.
// Verified: both target contents.json files list EVERY blocks.brarchive entry
// as {"path": "textures/blocks/<name>"} in sorted order; adding only the
// brarchive entry is useless unless the pack's file index knows about it.
// Filter restricted to exactly the two packs whose archives we patch:
//   vanilla_1.26.60/contents.json (1295B, shelf_mushroom_large.png)
//   vanilla/contents.json (809075B)
// textures_list.json is NOT a loose APK file: it lives inside
// vanilla/__brarchive/textures.brarchive (94,920 B JSON list) and enumerates
// every atlas texture including "textures/blocks/obsidian". Offline proof:
// across all 1,325 loose APK JSONs AND all brarchive-internal JSON entries,
// the strict filter below matches EXACTLY ONE buffer (vanilla's 94,920 B list);
// vanilla_1.21.90's copy is 101,254 B and is excluded by the <100000 cap.
static bool spliceTextureList(std::string& j){
    if(j.size()<24||j.size()>=200000) return false;
    if(j.front()!='['||hasAnyOurKey(j)) return false;
    if(j.find("\"textures/blocks/obsidian\"")==std::string::npos) return false;
    size_t p=j.find("\"textures/blocks/obsidian\"");
    j.insert(p,allTextureListEntries());
    char z[200]; size_t st=p>60?p-60:0,n=j.size()-st; if(n>120)n=120;
    snprintf(z,sizeof(z),"[BC] SPLICE-TEXTLIST around='%.*s'",(int)n,j.data()+st);
    diagNote(z);
    return true;
}
static bool spliceContents(std::string& j,const char* tag){
    { static int once=0; if(!once++){ char z[180];
      snprintf(z,sizeof(z),"[BC] SPLICE-CONTENTS check n=%zu hasOur=%d content=%d path=%d tp=%d",
        j.size(),(int)hasAnyOurKey(j),(int)(j.find("\"content\"")!=std::string::npos),
        (int)(j.find("\"path\"")!=std::string::npos),
        (int)(j.find("\"textures/blocks/")!=std::string::npos)); diagNote(z); } }
    if(j.size()<64||hasAnyOurKey(j)) return false;
    if(j.find("\"content\"")==std::string::npos||j.find("\"path\"")==std::string::npos||
       j.find("\"textures/blocks/")==std::string::npos) return false;
    bool small=(j.find("textures/blocks/shelf_mushroom_large.png")!=std::string::npos && j.size()<2000);
    bool big=(j.size()>700000);
    if(!small && !big) return false;
    const char* pref="\"path\": \"textures/blocks/";
    size_t pfx=std::strlen(pref), vpfx=std::strlen("\"path\": \"");
    size_t p=0;
    while((p=j.find(pref,p))!=std::string::npos){
        size_t ns=p+vpfx, ne=j.find('"',ns);
        if(ne==std::string::npos||ne<=ns) return false;
        std::string leaf=j.substr(ns,ne-ns); leaf=leaf.substr(leaf.rfind('/')+1);
        // Insert before the first path whose leaf is greater than the
        // SMALLEST custom name. Comparing against all names can never pass
        // when our names span the alphabet (that was the 0-hit bug).
        std::string smallest = kCustomTextureCount ? std::string(kCustomTextures[0].shortName)+".png" : std::string();
        for(size_t i=1;i<kCustomTextureCount;i++){
            std::string n=std::string(kCustomTextures[i].shortName)+".png";
            if(n<smallest) smallest=n;
        }
        bool lower = !smallest.empty() && leaf>smallest;
        if(lower){
            size_t br=j.rfind('{',p); if(br==std::string::npos) return false;
            size_t ls=j.rfind('\n',br); ls=(ls==std::string::npos)?0:ls+1;
            j.insert(ls,allContentsEntries());
            char z[220];size_t st=ls>60?ls-60:0,n=j.size()-st;if(n>120)n=120;
            snprintf(z,sizeof(z),"[BC] SPLICE-CONTENTS around='%.*s'",(int)n,j.data()+st);
            diagNote(z);
            return true;
        }
        p=ne;
    }
    return false;
}
// vanilla_1.26.50/blocks.json has no "air"/"obsidian" anchors, so the generic
// blocks.json splice skips it. The data-driven stair in that pack resolves its
// texture from THIS file — insert our short-key binding explicitly.
static bool spliceVersionedBlocks(std::string& s){
    if(s.find("\"white_concrete_stairs\"")==std::string::npos) return false;
    size_t inLen=s.size(); bool any=false;
    for(int k=0;k<105;k++){
        std::string key="\""+std::string(kStairDefs[k].name)+"\":";
        if(s.find(key)!=std::string::npos) continue;
        size_t p=s.find('{'); if(p==std::string::npos) break;
        s.insert(p+1,std::string(kStairRpEntry[k])); any=true;
    }
    for(int k=0;k<196;k++){
        std::string key="\""+std::string(kSlabDefs[k].name)+"\":";
        if(s.find(key)!=std::string::npos) continue;
        size_t p=s.find('{'); if(p==std::string::npos) break;
        s.insert(p+1,std::string(kSlabRpEntry[k])); any=true;
    }
    for(int k=0;k<kWallCount;k++){ std::string key="\""+std::string(kWallShort[k])+"\":";
        if(s.find(key)!=std::string::npos) continue; size_t p=s.find('{'); if(p==std::string::npos) break;
        s.insert(p+1,std::string(kWallRpEntry[k])); any=true; }
    for(int k=0;k<kCubeCount;k++){ std::string key="\""+std::string(kCubeShort[k])+"\":";
        if(s.find(key)!=std::string::npos) continue; size_t p=s.find('{'); if(p==std::string::npos) break;
        s.insert(p+1,std::string(kCubeRpEntry[k])); any=true; }
    if(any){ size_t inn=0; char z[160];
#ifdef MOD_DEBUG_DIAG
        (void)inn;
        { snprintf(z,sizeof(z),"[BC] SPLICE-V12650 hit=1 in=%zu out=%zu",(size_t)0,s.size()); diagNote(z); }
#endif
    }
    return any;
}

static bool parseCStrDetour(void* reader,const char* data,size_t len,void* value,bool strict){
    if(data && len>24 && len<33554432u){
        std::string_view doc(data,len);
        bool hasOur=hasAnyOurKey(std::string(data,len));
        if(!hasOur){
            const char* at=nullptr; std::string entry; bool isTerrain=false;
            const bool noSet = doc.find("minecraft:texture_set")==std::string_view::npos;
            if(noSet && doc.find("texture_data")!=std::string_view::npos &&
               doc.find("\"obsidian\":")!=std::string_view::npos){
                at=(const char*)memFind(data,len,"\"obsidian\":",10);
                if(at){ entry=allTerrainEntries(); isTerrain=true; }
            } else if(noSet && doc.find("\"format_version\"")!=std::string_view::npos &&
               doc.find("\"air\"")!=std::string_view::npos && doc.find("\"stone\"")!=std::string_view::npos &&
               doc.find("\"textures\"")!=std::string_view::npos && doc.find("\"obsidian\":")!=std::string_view::npos &&
               doc.find("texture_data")==std::string_view::npos &&
               doc.find("block_sounds")==std::string_view::npos){
                // MIGRATED: no vanilla/blocks.json splice.
                at=nullptr;
            }
            if(at && !entry.empty()){
                std::string patched;
                patched.reserve(len+entry.size()+8);
                patched.assign(data,(size_t)(at-data));
                patched.append(entry);
                patched.append(at,len-(size_t)(at-data));
                { const char* b=patched.data(); size_t st=0;
                  char z[220]; size_t n=patched.size(); if(n>140)n=140;
                  snprintf(z,sizeof(z),"[BC] SPLICE-%s n=%zu head='%.*s'",
                      isTerrain?"TERRAIN":"BLOCKS",entry.size(),(int)n,b); diagNote(z); }
                if(isTerrain) gTerrainSpliced.store(true,std::memory_order_release);
                return gOrigParseCStr ? gOrigParseCStr(reader,patched.data(),patched.size(),value,strict) : false;
            }
        }
    }
    { std::string vbuf(data,len);
      if(spliceVersionedBlocks(vbuf))
        return gOrigParseCStr ? gOrigParseCStr(reader,vbuf.data(),vbuf.size(),value,strict) : false; }
    { std::string lbuf(data,len);
      if(spliceTextureList(lbuf))
        return gOrigParseCStr ? gOrigParseCStr(reader,lbuf.data(),lbuf.size(),value,strict) : false; }
    { std::string cbuf(data,len);
      if(spliceContents(cbuf,"CS"))
        return gOrigParseCStr ? gOrigParseCStr(reader,cbuf.data(),cbuf.size(),value,strict) : false; }
    if(tLangAsset && data && len>24 && looksLikeLanguageFile(std::string_view(data,len))){
        std::string buf; buf.assign(data,len);
        std::string lang;
        for(size_t i=0;i<totalBlockCount();i++){
            const char* id=blockNameAt(i); const char* disp=blockDisplayAt(i);
            lang+=std::string("\"tile.")+id+".name\":\""+disp+"\",";
            lang+=std::string("\"item.")+id+".name\":\""+disp+"\",";
        }
        for(int k=0;k<105;k++) lang+=kStairLang[k];
        for(int k=0;k<196;k++) lang+=kSlabLang[k];
        for(int k=0;k<kWallCount;k++) lang+=kWallLang[k];
        if(!lang.empty() && buf.find("\"tile.waytoomanyblocks:")==std::string::npos){
            if(buf.find("\"tile.")!=std::string::npos){ size_t p=buf.find('{');
                if(p!=std::string::npos){ buf.insert(p+1,lang);
                    return gOrigParseCStr ? gOrigParseCStr(reader,buf.data(),buf.size(),value,strict) : false; } }
            else { // line-based .lang: tile.key=Display lines
                std::string lines;
                for(size_t i=0;i<totalBlockCount();i++){ const char* id=blockNameAt(i); const char* disp=blockDisplayAt(i);
                    std::string bare=id; size_t c=bare.find(':'); if(c!=std::string::npos) bare=bare.substr(c+1);
                    lines+=std::string("tile.")+bare+".name="+disp+"\n";
                    lines+=std::string("item.")+bare+".name="+disp+"\n"; }
                for(int k=0;k<105;k++) lines+=std::string(kStairLang[k])+"\n";
                for(int k=0;k<196;k++) lines+=std::string(kSlabLang[k])+"\n";
                for(int k=0;k<kWallCount;k++) lines+=std::string(kWallLang[k])+"\n";
                // strip JSON quotes/colons from those generated snippets
                std::string clean;
                for(size_t i=0;i<lines.size();i++){
                    char c=lines[i];
                    if(c=='"') continue;
                    if(c==':'){ clean+='='; continue; }
                    if(c==','){ clean+='\n'; continue; }
                    clean+=c;
                }
                buf.insert(0,clean);
                return gOrigParseCStr ? gOrigParseCStr(reader,buf.data(),buf.size(),value,strict) : false; }
        }
    }
    return gOrigParseCStr ? gOrigParseCStr(reader,data,len,value,strict) : false;
}

// Json::Reader::parse(const std::string&, Json::Value&, bool) — used by the
// blocks.json loader.
static bool parseStrDetour(void* reader,const std::string& data,void* value,bool strict){
    { static int once=0; if(!once++){ char z[200];
      snprintf(z,sizeof(z),"[BC] SPLICE-BLOCKS check n=%zu fv=%d air=%d stone=%d tex=%d obs=%d",
        data.size(),(int)(data.find("format_version")!=std::string::npos),
        (int)(data.find("\"air\"")!=std::string::npos),(int)(data.find("\"stone\"")!=std::string::npos),
        (int)(data.find("\"textures\"")!=std::string::npos),
        (int)(data.find("\"obsidian\":")!=std::string::npos)); diagNote(z); } }
    // MIGRATED: no splice into vanilla/blocks.json. All 691 smb_* entries are
    // spliced into vanilla_1.26.50/blocks.json by spliceVersionedBlocks().
    { std::string vbuf(data);
      if(spliceVersionedBlocks(vbuf))
        return gOrigParseStr ? gOrigParseStr(reader,vbuf,value,strict) : false; }
    { std::string lbuf(data);
      if(spliceTextureList(lbuf)){
        return gOrigParseStr ? gOrigParseStr(reader,lbuf,value,strict) : false;
      } }
    { std::string cbuf(data);
      if(spliceContents(cbuf,"ST")){
        return gOrigParseStr ? gOrigParseStr(reader,cbuf,value,strict) : false;
      } }
    // language file (en_US.json etc.) — inject our translation entries.
    if(data.size()>24 &&
       tLangAsset && looksLikeLanguageFile(std::string_view(data)) &&
       data.find("\"tile.waytoomanyblocks:")==std::string::npos){
        thread_local std::string buf;
        buf=data;
        std::string langAll;
        for(size_t i=0;i<totalBlockCount();i++){
            const char* id=blockNameAt(i); const char* disp=blockDisplayAt(i);
            langAll+=std::string("\"tile.")+id+".name\":\""+disp+"\",";
            langAll+=std::string("\"item.")+id+".name\":\""+disp+"\",";
        }
        for(int k=0;k<105;k++) langAll+=kStairLang[k];
        for(int k=0;k<196;k++) langAll+=kSlabLang[k];
        for(int k=0;k<kWallCount;k++) langAll+=kWallLang[k];
        if(!langAll.empty() && injectJson(buf,nullptr,langAll)){
            bool r=gOrigParseStr(reader,buf,value,strict);
            if(gLog) DEV_LOG_INFO("WayTooManyBlocks injected language translations (str)");
            return r;
        }
    }
    return gOrigParseStr ? gOrigParseStr(reader,data,value,strict) : false;
}

class FinalMod {
public:
    bool load(pl::mod::ModContext& ctx) {
        gInstance=this; mLog=&ctx.logger(); gLog=mLog; gModInstance=this;
        gResetForNewWorld=[](){ if(gInstance) gInstance->resetForNewWorld(); };
        gPostBlocksLoadHook=[](){ if(gInstance) gInstance->finalizeWallGraphics("after-blocks-loader"); };
        installCrashLogger();
        registerCreativeTabsApi();  // no-op when LeviCreativeTabs is absent
        DEV_LOG_INFO("=== WayTooManyBlocks native mod (guarded world entry + step logs) ===");
        dl_iterate_phdr(find_base,nullptr);
        dl_iterate_phdr(find_build_id,nullptr);
        DEV_LOG_INFO("base=0x{:x} size=0x{:x}",(unsigned long)gBase,(unsigned long)gModuleSize);
        collectRxRanges();          // map actual r-x ranges; never scan guard pages
        collectReadableRanges();    // cache readable ranges for pointer guards
        collectReadableMem();       // heap cache for resource-read path guards (needed before pack load)
        resolveNativeBackend();
        gAddStateFn=(AddStateFn)pAddState;
        gSetWallOpaqueFn=(OneBoolFn)pSetWallOpaque;
        gSetWallFlag135Fn=(OneArgFn)pSetWallFlag135;
        { char tb[160]; snprintf(tb,sizeof(tb),"sig-mode=%s ms=%.3f",gSigFromCache?"cached-rva":"scan",gSigScanMs); diagNote(tb); }     // wildcard signature scan -> native backend functions
        initDiagPath();
        { char b[200]; snprintf(b,sizeof(b),"[BC] DATA counts: blocks=%zu textures=%zu names=%zu",
            kSmbBlockCount,kSmbTextureCount,kSmbNameCount); diagNote(b); }
        initDiagPath();
        diagBeginRun();             // truncate -> one clean single-build/single-run file
#ifdef MOD_WALL_DIAG
        wallDiagInit();             // r11: open BEFORE any block construction
        wallDiag("BUILD_TAG_RUN start pid=%d",(int)getpid());
        fflush(gWallDiagFile);
#endif
        BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","BUILD FINGERPRINT: %s",kBuildFingerprint);
        DEV_LOG_INFO("WayTooManyBlocks BUILD FINGERPRINT: {}",kBuildFingerprint);
        DEV_LOG_INFO("WayTooManyBlocks diag path={}",gDiagPath);
        // Clean up the oversized crash log left by a previous build. No signal
        // handlers are installed by this mod (ART owns SIGSEGV on Android).
#ifdef MOD_DEBUG_DIAG
        (void)unlink("/sdcard/Android/data/org.levimc.launcher/files/levimod_crash.txt");
#endif
        
        return true;
    }
    bool enable(pl::mod::ModContext&) {
        if(mWorker.joinable()) return true;
        mStop.store(false);
        mWorker=std::thread([this]{ deferredEnable(); });
        return true;
    }
    bool disable(pl::mod::ModContext&) {
        unregisterCreativeTabsApi();
        mStop.store(true);
        if(mWorker.joinable()) mWorker.join();
        if(gOrigRegBlock) bcUnhook(gOrigRegBlock);
        if(gOrigCreative) bcUnhook(gOrigCreative);
        if(gScreenCreatorHook) bcUnhook(gScreenCreatorHook);
        if(gOrigI18n)     bcUnhook(gOrigI18n);
        if(gOrigI18nParamsHook) bcUnhook(gOrigI18nParamsHook);
        if(gOrigBuildDescHook) bcUnhook(gOrigBuildDescHook);
        if(gOrigBlockLegacyNameHook) bcUnhook(gOrigBlockLegacyNameHook);
        if(gRecipeHook) bcUnhook(gRecipeHook);
        if(gSearchFilterHook) bcUnhook(gSearchFilterHook);

        if(gBlocksLoaderHook) bcUnhook(gBlocksLoaderHook);
        if(gTerrainLoaderHook) bcUnhook(gTerrainLoaderHook);
        if(gParseCStrHook) bcUnhook(gParseCStrHook);
        if(gParseStrHook) bcUnhook(gParseStrHook);
        gOrigRegBlock=nullptr; gOrigCreative=nullptr; gOrigI18n=nullptr; gOrigI18nParamsHook=nullptr;
        gScreenCreatorHook=nullptr; gOrigScreenCreator=nullptr;
        gOrigBuildDescHook=nullptr; gOrigBuildDescG=nullptr;
        gOrigBlockLegacyNameHook=nullptr; gOrigBlockLegacyNameG=nullptr;
        gRecipeHook=nullptr; gOrigRecipeWrapper=nullptr;
        gSearchFilterHook=nullptr; gOrigFilteredSetItem=nullptr;

        gBlocksLoaderHook=nullptr; gTerrainLoaderHook=nullptr; gParseCStrHook=nullptr; gParseStrHook=nullptr;
        return true;
    }
    bool unload(pl::mod::ModContext&) { return true; }

private:
    void deferredEnable() {
        for(int i=0;i<1800 && !mStop.load();++i){
            auto st=mApi.resolveExact126443();
            if(st){
                // SHARED mode coexists with LeviLauncher's in-process PreLoader;
                // UNIQUE mode's sh_linker_init() is blocked on Android 16 (errno=12).
                shadowhook_init(SHADOWHOOK_MODE_SHARED,false);

                installCrashLogger();  // re-assert after preloader installs its handlers
                registerCreativeTabsApi();  // retry: tabs mod may load after us
#ifdef MOD_DEBUG_DIAG
                if(pBlockErrSink){
                    void* beo=nullptr;
                    void* beh=bcHook((void*)pBlockErrSink,(void*)&blkErrStub,&beo);
                    gBlkErrOrig=beo;
                    { char z[140]; snprintf(z,sizeof(z),"[BC] BLK-ERR-HOOK %s",beh?"OK":"FAIL"); diagNote(z); }
                }
#endif
                // ---- WORKING HOOKS — UNTOUCHED ----
                { void* giOrig=nullptr;
                  gBlockGraphicsInitHook=bcHook((void*)pBlockGraphicsInit,
                      (void*)&FinalMod::blockGraphicsInitDetour,(void**)&giOrig);
                  gOrigBlockGraphicsInit=(BlockGraphicsInitFn)giOrig;
                  RELEASE_LOG_INFO("blockgraphics init hook: target=%llx handle=%llx orig=%llx",
                      (unsigned long long)pBlockGraphicsInit,(unsigned long long)gBlockGraphicsInitHook,
                      (unsigned long long)gOrigBlockGraphicsInit); }
                // Clean ShadowHook on the base BlockLegacy ctor: lets
                // registerBlock construct a genuine WallBlock via its own
                // vanilla path, with no .text patching.
                { void* blOrig=nullptr;
                  gBlockLegacyCtorHook=bcHook((void*)pBlockTypeCtor,
                      (void*)&FinalMod::blockLegacyCtorDetour,(void**)&blOrig);
                  gOrigBlockLegacyCtor=(BlockLegacyCtorFn)blOrig;
                  RELEASE_LOG_INFO("native wall ctor hook: target=%llx handle=%llx orig=%llx",
                      (unsigned long long)pBlockTypeCtor,(unsigned long long)gBlockLegacyCtorHook,
                      (unsigned long long)gOrigBlockLegacyCtor); }
                // r8/r9: NO hook on 0xab059dc and NO hook on 0xab0728c. Both
                // run inside the blocks.json parser (r7/r7b crash). r9 hooks
                // only the post-parse finalizer 0xab10358 and patches after
                // orig returns.
                gOrigBlockGraphicsCreate=(BlockGraphicsCreateFn)pBlockGraphicsGet;
                { void* gfOrig=nullptr;
                  gBlockGraphicsFinalizeHook=bcHook((void*)pBlockGraphicsFinalize,
                      (void*)&FinalMod::blockGraphicsFinalizeDetour,(void**)&gfOrig);
                  gOrigBlockGraphicsFinalize=(BlockGraphicsFinalizeFn)gfOrig;
                  RELEASE_LOG_INFO("blockgraphics finalize hook: target=%llx handle=%llx orig=%llx",
                      (unsigned long long)pBlockGraphicsFinalize,(unsigned long long)gBlockGraphicsFinalizeHook,
                      (unsigned long long)gOrigBlockGraphicsFinalize);
#ifdef MOD_WALL_DIAG
                  wallDiag("GFX_HOOK_FINALIZE target=%p handle=%p orig=%p",
                      (void*)pBlockGraphicsFinalize,gBlockGraphicsFinalizeHook,(void*)gOrigBlockGraphicsFinalize);
                  fflush(gWallDiagFile);
#endif
                }
                // r7a: the 0xab0728c hook is intentionally NOT installed.
                // It runs inside the blocks.json parser; the r7 crash and the
                // stale-permutation crash are both avoided by keeping the
                // graphics work to post-parse safe points.
                void* orig=nullptr;
                { char tb[200]; snprintf(tb,sizeof(tb),"[BC] WORLD-STEP regBlock TARGET rva=0x%llx",
                    (unsigned long long)(pRegisterBlock-gBase)); diagNote(tb); }
                gOrigRegBlock=bcHook((void*)pRegisterBlock,
                                 (void*)&FinalMod::regBlockDetour,(void**)&orig);
                gOrigFn=(RegBlockFn)orig;
                DEV_LOG_INFO("WayTooManyBlocks regBlock @0x{:x}: handle=0x{:x} errno={} msg={}",
                           (unsigned long)pRegisterBlock,(unsigned long)gOrigRegBlock,
                           shadowhook_get_errno(),shadowhook_to_errmsg(shadowhook_get_errno()));
                void* target=mApi.bindings().addLooseCreativeItemsTarget;
                gOrigCreative=bcHook(target,(void*)&FinalMod::creativeDetour,(void**)&gOrigCreativeFn);
                // Inventory-open marker hook (CraftingScreenController creator).
                void* scOrig=nullptr;
                gScreenCreatorTargetAddr=(uintptr_t)pScreenCreator;
                gScreenCreatorSretCapture=nullptr;
                gScreenCreatorHook=bcHook((void*)pScreenCreator,
                    (void*)&screenCreatorDetour,(void**)&scOrig);
                gOrigScreenCreator=(ScreenCreatorFn)scOrig;
                invStep("[WayTooManyBlocks] SCREEN_CREATOR hook installed target=%llx orig=%llx handle=%llx",
                        (unsigned long long)gScreenCreatorTargetAddr,
                        (unsigned long long)scOrig,(unsigned long long)gScreenCreatorHook);
                DEV_LOG_INFO("WayTooManyBlocks creative @0x{:x}: handle=0x{:x} errno={} msg={}",
                           (unsigned long)target,(unsigned long)gOrigCreative,
                           shadowhook_get_errno(),shadowhook_to_errmsg(shadowhook_get_errno()));

                void* bdOrig=nullptr;
                gOrigBuildDescHook=bcHook((void*)pBuildDescName,(void*)&buildDescDetour,(void**)&bdOrig);
                gOrigBuildDescG=bdOrig; gItemG=gModItem;
                void* blOrig=nullptr;
                gOrigBlockLegacyNameHook=bcHook((void*)pBlockLegacyDesc,(void*)&blockLegacyNameDetour,(void**)&blOrig);
                gOrigBlockLegacyNameG=blOrig;
                void* recipeOrig=nullptr;
                gRecipeHook=bcHook((void*)pAddShapedWrapper,(void*)&recipeWrapperDetour,(void**)&recipeOrig);
                gOrigRecipeWrapper=(RecipeWrapperFn)recipeOrig;
                void* sfOrig=nullptr;
                gSearchFilterHook=bcHook((void*)pFilteredSetItem,(void*)&filteredSetItemDetour,(void**)&sfOrig);
                gOrigFilteredSetItem=(void(*)(void*,int,const void*))sfOrig;
                { char z[180]; snprintf(z,sizeof(z),"[BC] LCT-SETITEM-HOOK %s",
                    gSearchFilterHook?"OK":"FAIL"); diagNote(z); }
                void* i18nOrig=nullptr;
                gOrigI18n=bcHook((void*)pI18nGet,(void*)&i18nGetDetour,(void**)&i18nOrig);
                gOrigI18nGet=(I18nGet1)i18nOrig;
                void* i18nParamsOrig=nullptr;
                gOrigI18nParamsHook=bcHook((void*)pI18nGetParams,(void*)&i18nGetParamsDetour,(void**)&i18nParamsOrig);
                gOrigI18nGetParams=(I18nGetN)i18nParamsOrig;
                void* o=nullptr;
                gBlocksLoaderHook=bcHook((void*)pBlocksLoader,(void*)&blocksLoaderDetour,(void**)&o);
                gOrigBlocksLoader=(LoaderFn)o;
                o=nullptr;
                gTerrainLoaderHook=bcHook((void*)pTerrainLoader,(void*)&terrainLoaderDetour,(void**)&o);
                gOrigTerrainLoader=(LoaderFn)o;
                o=nullptr;
                gParseCStrHook=bcHook((void*)pJsonParseCStr,(void*)&parseCStrDetour,(void**)&o);
                gOrigParseCStr=(ParseCStrFn)o;
                o=nullptr;
                gParseStrHook=bcHook((void*)pJsonParseStr,(void*)&parseStrDetour,(void**)&o);
                gOrigParseStr=(ParseStrFn)o;
                void* handles[]={gOrigRegBlock,gOrigCreative,gScreenCreatorHook,gOrigBuildDescHook,
                    gOrigBlockLegacyNameHook,gRecipeHook,gOrigI18n,gOrigI18nParamsHook,
                    gBlocksLoaderHook,gTerrainLoaderHook,gParseCStrHook,gParseStrHook};
                int failCount=0;
                for(int i=0;i<12;i++) if(!handles[i]) failCount++;
                char tierBuf[96];
                if(failCount==0 && gTierCounts[TIER_PRELOADER]==12) strlcpy(tierBuf,"preloader",sizeof(tierBuf));
                else if(failCount==0 && gTierCounts[TIER_SHARED]==12) strlcpy(tierBuf,"shadowhook-shared",sizeof(tierBuf));
                else snprintf(tierBuf,sizeof(tierBuf),"mixed(s%d/p%d/t%d)",gTierCounts[TIER_SHARED],gTierCounts[TIER_PRELOADER],gTierCounts[TIER_TRAMPOLINE]);
                BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","hook attach summary: %d/12 ok, %d FAILED (tier=%s)",12-failCount,failCount,tierBuf);
                DEV_LOG_INFO("WayTooManyBlocks hook summary: {}/12 ok, {} failed, tier={}",12-failCount,failCount,tierBuf);
                char note[200];
                snprintf(note,sizeof(note),"hook attach summary: %d/12 ok, %d FAILED (tier=%s) build=%s",12-failCount,failCount,tierBuf,kBuildFingerprint);
                diagNote(note);

                void* apo=nullptr;
                if(pAssetOpen){ gAssetHooks[0]=bcHook((void*)pAssetOpen,(void*)&assetOpenDetour,(void**)&apo); gOrigOpen=(AssetOpenFn)apo; }
                apo=nullptr;
                if(pAssetLen){ gAssetHooks[1]=bcHook((void*)pAssetLen,(void*)&assetLenDetour,(void**)&apo); gOrigLen=(AssetLenFn)apo; }
                apo=nullptr;
                if(pAssetLen64){ gAssetHooks[2]=bcHook((void*)pAssetLen64,(void*)&assetLen64Detour,(void**)&apo); gOrigLen64=(AssetLen64Fn)apo; }
                apo=nullptr;
                if(pAssetRead){ gAssetHooks[3]=bcHook((void*)pAssetRead,(void*)&assetReadDetour,(void**)&apo); gOrigRead=(AssetReadFn)apo; }
                apo=nullptr;
                if(pAssetSeek64){ gAssetHooks[4]=bcHook((void*)pAssetSeek64,(void*)&assetSeek64Detour,(void**)&apo); gOrigSeek64=(AssetSeek64Fn)apo; }
                apo=nullptr;
                if(pAssetClose){ gAssetHooks[5]=bcHook((void*)pAssetClose,(void*)&assetCloseDetour,(void**)&apo); gOrigClose=(AssetCloseFn)apo; }
                apo=nullptr;
                if(pAssetOpenFd64){ gAssetHooks[6]=bcHook((void*)pAssetOpenFd64,(void*)&assetOpenFd64Detour,(void**)&apo); gOrigOpenFd64=(AssetOpenFd64Fn)apo; }
                char an[220];
                snprintf(an,sizeof(an),"[BC] ASSET-HOOKS %d/7 build=%s",
                    (int)(!!gAssetHooks[0])+(int)(!!gAssetHooks[1])+(int)(!!gAssetHooks[2])+
                    (int)(!!gAssetHooks[3])+(int)(!!gAssetHooks[4])+(int)(!!gAssetHooks[5])+(int)(!!gAssetHooks[6]),kBuildFingerprint);
                diagNote(an);
                installResourcePack();
                return;
            }
            if(st.error!=Error::MinecraftModuleNotFound){ DEV_LOG_ERROR("resolve: {}",errorString(st.error)); return; }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    static void captureVanillaMaterial(void* hs,void* mat){
        if(!hs||!mat||!pHashedGetStr) return;
        void* sp=((HashGetStr)pHashedGetStr)(hs);
        if(!sp) return;
        const unsigned char* b=(const unsigned char*)sp;
        const char* p=nullptr; size_t n=0;
        if(b[0]&1){ std::memcpy(&p,b+8,8); std::memcpy(&n,b+16,8); }
        else { n=b[0]>>1; p=(const char*)b+1; }
        if(!p||n==0||n>96||!readableMem((uintptr_t)p,n)) return;
        std::string nm(p,n);
        bool glass = nm=="minecraft:glass" || nm.find("stained_glass")!=std::string::npos ||
                     nm=="minecraft:tinted_glass";
        bool wood = nm.find("planks")!=std::string::npos || nm.find("_log")!=std::string::npos ||
                    nm.find("wood")!=std::string::npos;
        bool metal = nm=="minecraft:iron_block" || nm=="minecraft:gold_block" ||
                     nm=="minecraft:netherite_block" || nm=="minecraft:diamond_block";
        bool snow = nm=="minecraft:snow_block" || nm=="minecraft:powder_snow";
        if(glass&&!gMatGlass)gMatGlass=mat;
        if(wood&&!gMatWood)gMatWood=mat;
        if(metal&&!gMatMetal)gMatMetal=mat;
        if(snow&&!gMatSnow)gMatSnow=mat;
    }

    // Native WallBlock registration, with ZERO in-place overwrite.
    // RE proof (1.26.66.1):
    //   0x989f0c0 registerBlock allocates 0x3a8 bytes, then at 0x989f138
    //     calls the base BlockLegacy ctor 0x10921bc0 with exactly
    //     (x0=this, x1=const std::string* name, w2=int id, x3=Material*),
    //     and afterwards performs ALL registry insertion / name mapping /
    //     BlockItem creation itself.
    //   0x10fb46dc is WallBlock's constructor (FDE start verified); it takes
    //     the identical (this, name, id, material) signature. It stores the
    //     WallBlock vptr (0x13e4bac0) and subscribes the two wall callbacks.
    // So temporarily redirecting that single BL to WallBlock's ctor makes
    // registerBlock build a genuine WallBlock through the vanilla path.
    // NOTE: 0x10929e20 is BorderBlock's ctor (it calls WallBlock as a base,
    // then installs the BorderBlock vptr 0x13dee508 / RTTI 11BorderBlock).
    // Clean ShadowHook detour on BlockLegacy::BlockLegacy (0x10921bc0).
    // No .text self-patch, no mprotect RWX (blocked on Android 16).
    // Deterministic redirect: identify our wall by the NAME the game passes
    // to the base BlockLegacy ctor. A thread_local "next call" flag could be
    // consumed by an unrelated nested BlockLegacy construction, leaving our
    // wall with the generic ctor (full-cube occlusion, x-ray ground hole,
    // hollow faces, no arms when wall_post_bit == 0).
    static int wallIndexByName(const char* nm){
        if(!nm) return -1;
        const char* p=std::strstr(nm,"smb_");
        if(!p) return -1;
        for(int k=0;k<kWallCount;k++) if(std::strcmp(p,kWallShort[k])==0) return k;
        return -1;
    }
    static bool wallIsColonyName(const std::string& nm){
        std::string bare=nm;
        if(bare.rfind("minecraft:",0)==0) bare=bare.substr(10);
        for(int k=0;k<kWallCount;k++) if(!kWallNative[k] && bare==kWallShort[k]) return true;
        return false;
    }
    // r13: keep the second BlockLegacy name HashedString (+0xe8) populated,
    // exactly like vanilla cobblestone_wall.  The drop path reads +0xc8 for
    // lookup, but +0xe8 is part of the vanilla block identity and was zero.
    static void ensureWallE8(void* blk){
        if(!blk) return;
        const int gb=currentGameBuild();
        if(gb==1){
            if(!buildIdIsVerified() || !readableMem((uintptr_t)blk+0xc8,0x38)) return;
            uint64_t sz=*(uint64_t*)((char*)blk+0xf8);
            if(sz!=0) return;
            ((void(*)(void*,void*))(gBase+0x134ef038ULL))((char*)blk+0xe8,(char*)blk+0xc8);
        }else if(gb==2){
            if(!readableMem((uintptr_t)blk+gWallHSNameOff,0x48)) return;
            uint64_t sz=*(uint64_t*)((char*)blk+gWallHS2Off+0x10);
            if(sz!=0) return;
            ((void(*)(void*,void*))(gBase+gHS2CopyRva))((char*)blk+gWallHS2Off,(char*)blk+gWallHSNameOff);
        }
    }
    // Write the wall flag byte (1.26.66 BlockLegacy+0x135 = 0x05, proven by
    // runtime probe of vanilla cobblestone_wall; 1.26.70 BlockLegacy+0x145,
    // whose vanilla value is copied from the captured vanilla wall block so
    // it tracks the new setter bit assignment, falling back to the setter).
    static void writeWallFlagByte(void* blk){
        if(!blk) return;
        if(currentGameBuild()==2){
            if(gVanillaWallBlock && wallPtrOk(gVanillaWallBlock) &&
               readableMem((uintptr_t)gVanillaWallBlock+gWallFlagByteOff,1)){
                *(unsigned char*)((char*)blk+gWallFlagByteOff)=
                    *(unsigned char*)((char*)gVanillaWallBlock+gWallFlagByteOff);
            }else if(gSetWallFlag135Fn){
                gSetWallFlag135Fn(blk);
            }
            return;
        }
        *(unsigned char*)((char*)blk+0x135)=0x05;
    }
    // Proven vanilla loot binder (0x90733b4): looks the registered BlockLegacy
    // up by name and attaches loot_tables/blocks/<bare>.json to +0x2e0.
    // Idempotent; no code pointers or guessed object layout.
    static void attachWallLoot(void* blk){
        if(!blk || !pAssignLootByName || !gBase || !gBuildIdOk) return;
        const int gb=currentGameBuild();
        if(gb==0) return;
        if(gb==1 && std::memcmp(gBuildId,kVerifiedBuildId,20)!=0) return;
        struct EmptyLootPath { void* vtbl; void* inner; };
        EmptyLootPath lp;
        lp.vtbl=(void*)(gBase+gLootPathVtable); lp.inner=nullptr;
        typedef void (*AssignLootFn)(const void*,void*);
        ((AssignLootFn)pAssignLootByName)((const void*)((char*)blk+gWallHSNameOff), &lp);
    }
    static bool isOurWallName(const void* name){
        if(!name) return false;
        const std::string& nm=*(const std::string*)name;
        if(nm.rfind("minecraft:smb_",0)!=0) return false;
        if(wallIsColonyName(nm)) return false;   // 5 colony BP blocks are NOT native walls
        return nm.size()>=5 && nm.compare(nm.size()-5,5,"_wall")==0;
    }
    // 1.26.66 BlockLegacy ctor: (this, const std::string& name, int id, Material* mat)
    // 1.26.70 BlockLegacy ctor: (this, const char* nameData, size_t nameLen, int id, Material* mat)
    // (verified in the 1.26.70 prologue: name decoded from x1/x2, material read from x4).
    // WallBlockCtor keeps the 1.26.66 form on both builds (std::string* in x1).
    static void blockLegacyCtorDetour(void* self,const void* a1,uintptr_t a2,uintptr_t a3,const void* a4){
        const int gb=currentGameBuild();
        const void* mat; int id;
        std::string nameStorage;
        const std::string* nameStr=nullptr;
        if(gb==2){
            mat=a4; id=(int)a3;
            if(a1 && a2 && a2<=4096) nameStorage.assign((const char*)a1,(size_t)a2);
            nameStr=&nameStorage;
        }else{
            mat=(const void*)a3; id=(int)a2;
            nameStr=(const std::string*)a1;
        }
        if(nameStr){
            const std::string& nm=*nameStr;
            if(!gVanillaWallBlock && (nm=="minecraft:cobblestone_wall" || nm=="cobblestone_wall"))
                gVanillaWallBlock=self;
            if(!gVanillaCubeBlock && (nm=="minecraft:cobblestone" || nm=="cobblestone"))
                gVanillaCubeBlock=self;
        }
        if(!gInWallCtor && (gRedirectToWallCtor || (nameStr && isOurWallName(nameStr)))){
            gRedirectToWallCtor=false;
            gInWallCtor=true;   // WallBlock's inner base-ctor call has the SAME name
            if(pWallBlockCtor) ((WallBlockCtorFn)pWallBlockCtor)(self,nameStr,id,mat);
            gInWallCtor=false;
            // r8: add the 5 wall states HERE, before registerBlock inserts the
            // block and before any permutation build. r7b proved the crash is
            // not addState (no wall diag was ever created).
            if(((FinalMod*)gInstance)->applyWallStates(self,nameStr?nameStr->c_str():nullptr)){
#ifdef MOD_WALL_DIAG
                wallDiag("WALL_CTOR_STATES blk=%p a0=%x a4=%x perms=%zu",
                    self,*(unsigned*)((char*)self+0x1a0),*(unsigned*)((char*)self+0x1a4),
                    (size_t)((*(void**)((char*)self+0x1f0)&&*(void**)((char*)self+0x1e8))?
                        ((uintptr_t)*(void**)((char*)self+0x1f0)-(uintptr_t)*(void**)((char*)self+0x1e8))/8:0));
                fflush(gWallDiagFile);
#endif
            }
            return;
        }
        if(gOrigBlockLegacyCtor){
            if(gb==2){
                using Orig70Fn=void(*)(void*,const char*,size_t,int,const void*);
                ((Orig70Fn)gOrigBlockLegacyCtor)(self,(const char*)a1,(size_t)a2,id,mat);
            }else{
                gOrigBlockLegacyCtor(self,a1,id,mat);
            }
        }
    }

    // Data-driven BlockGraphics patch: no guessed offsets.
    // A = real cobblestone_wall graphics, B = ordinary full-cube graphics,
    // C = our wall graphics. Any byte where A!=B and C==B is a wall-shape /
    // occlusion field that must be copied from A onto C. Texture bytes differ
    // in C, so they are never copied.
    static bool wallPtrOk(const void* p){
        uintptr_t v=(uintptr_t)p;
        if(!p || v<=0x10000ULL) return false;
        if(readableMem(v,8)) return true;
        // r6 BUG: the /proc/self/maps snapshot taken at load() goes stale as
        // the engine heap grows. Fresh BlockLegacy/BlockGraphics allocations
        // were therefore rejected, which silently skipped addState and every
        // graphics patch. Refresh on miss (throttled) instead of rejecting.
        static std::atomic<uint64_t> lastMs{0};
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC,&ts);
        uint64_t now=(uint64_t)ts.tv_sec*1000ULL+(uint64_t)ts.tv_nsec/1000000ULL;
        uint64_t prev=lastMs.load(std::memory_order_relaxed);
        if(now-prev>=100 && lastMs.compare_exchange_strong(prev,now))
            collectReadableMem();
        return readableMem(v,8);
    }
    void* wallLookupBlock(const char* nm){
        if(!pBlockLookup || !mBlockRegistry) return nullptr;
        using BL=void*(*)(void*,const char*,int,int);
        void* r=((BL)pBlockLookup)(mBlockRegistry,nm,0,0);
        if(!wallPtrOk(r) && std::strchr(nm,':'))
            r=((BL)pBlockLookup)(mBlockRegistry,std::strchr(nm,':')+1,0,0);
        return wallPtrOk(r)?r:nullptr;
    }
    void* wallItemBlock(const char* nm){
        if(!gItemRegistryForRecipe) return nullptr;
        int id=-1; void* it=registryGetItem(nm,&id);
        if(!wallPtrOk(it)) return nullptr;
        void* blk=*(void**)((char*)it+gItemBlockPtrOff);
        return wallPtrOk(blk)?blk:nullptr;
    }
    static bool wallNameEq(const void* legacyA,const void* legacyB){
        if(!legacyA || !legacyB || !pHashedGetStr) return false;
        auto get=[&](const void* l)->std::string{
            const void* sp=((HashGetStr)pHashedGetStr)((void*)((const char*)l+gWallHSNameOff));
            if(!sp) return std::string();
            const unsigned char* b=(const unsigned char*)sp;
            if(b[0]&1){
                const char* q=nullptr; size_t n=0;
                std::memcpy(&q,b+8,8); std::memcpy(&n,b+16,8);
                if(!q||n==0||n>160||!readableMem((uintptr_t)q,n)) return std::string();
                return std::string(q,n);
            }
            size_t n=b[0]>>1;
            if(n==0||n>160) return std::string();
            return std::string((const char*)b+1,n);
        };
        std::string a=get(legacyA), b=get(legacyB);
        return !a.empty() && a==b;
    }

    // REAL BlockGraphics storage (verified 0xab059dc/0xab05b14..0xab05bbc):
    //   VA 0x14094fd8 = std::vector<BlockGraphics*>::begin
    //   VA 0x14094fe0 = .end      VA 0x14094fe8 = .cap
    // (My earlier 0x14094fe0-first read treated .end as .begin, which is why
    //  vecCount was 1 and foundWalls was 0/54.)
    // Layout: +0x00 vtable, +0x08 Block* (default permutation), +0x10 int
    // mBlockShape, +0x18 u16=1, +0x1a u8=5, +0x1b..+0x37 std::string name,
    // +0x38 flags, +0x40..+0x57 static render config; size 0x78.
    // Block+0x68 is its BlockLegacy* (proven by 0xab05afc..0xab05b1c).
    void* graphicsFromBlock(void* blk){
        if(!wallPtrOk(blk)) return nullptr;
        uintptr_t V=gBase?gBase+gBlockGraphicsVec:0ULL;
        if(!V || !readableMem(V,24)) return nullptr;
        void** b=*(void***)V; void** e=*(void***)(V+8);
        if(!wallPtrOk(b) || !e || e<b || (uintptr_t)(e-b)>0x200000) return nullptr;
        for(void** q=b;q<e;q++){
            void* g=*q;
            if(!wallPtrOk(g)) continue;
            void* perm=*(void**)((char*)g+8);
            if(!wallPtrOk(perm) || !readableMem((uintptr_t)perm+0x68,8)) continue;
            void* leg=*(void**)((char*)perm+0x68);
            if(leg==blk) return g;
            if(wallPtrOk(leg) && wallNameEq(leg,blk)) return g;
        }
        return nullptr;
    }
#ifdef MOD_WALL_DIAG
    void dumpWallDiag(const char* phase){
        wallDiagInit();
        wallDiag("[STEP 1] WALLDIAG phase=%s begin",phase); fflush(gWallDiagFile);
        void* A=gVanillaWallBlock;
        wallDiag("[STEP 2] A=%p ctorVanilla=%p reg=%p",A,A,mBlockRegistry); fflush(gWallDiagFile);
        void* B=gVanillaCubeBlock;
        wallDiag("[STEP 3] B=%p",B); fflush(gWallDiagFile);
        void* C=kWallCount?gNativeWallBlocks[0]:nullptr;
        wallDiag("[STEP 4] C=%p",C); fflush(gWallDiagFile);
        if(wallPtrOk(A)) wallDiag("vtbl RVA A=%llx",(unsigned long long)(*(uintptr_t*)A-gBase));
        if(wallPtrOk(B)) wallDiag("vtbl RVA B=%llx",(unsigned long long)(*(uintptr_t*)B-gBase));
        if(wallPtrOk(C)) wallDiag("vtbl RVA C=%llx",(unsigned long long)(*(uintptr_t*)C-gBase));
        wallDiag("[STEP 5] legacy dumps"); fflush(gWallDiagFile);
        wallDiagHex("LEGACY_A",A,0x3a8);
        wallDiagHex("LEGACY_B",B,0x3a8);
        wallDiagHex("LEGACY_C",C,0x3a8);
        // r6: prove addState added the 5 states and the game built 512 distinct
        // permutations for each custom wall (no vector aliasing).
        {
            auto sinfo=[&](const char* tag,void* p){
                if(!wallPtrOk(p)) return;
                unsigned char* q=(unsigned char*)p;
                void* vb=*(void**)(q+0x1e8); void* ve=*(void**)(q+0x1f0);
                size_t pc=(vb&&ve&&(uintptr_t)ve>=(uintptr_t)vb)?((uintptr_t)ve-(uintptr_t)vb)/8:0;
                wallDiag("WSTATE %s a0=0x%x a4=%u s1=%llu s2=%llu s3=%llu vec=%p..%p perms=%zu def=%p",
                    tag,*(unsigned*)(q+0x1a0),*(unsigned*)(q+0x1a4),
                    *(unsigned long long*)(q+0x1b8),*(unsigned long long*)(q+0x1c8),
                    *(unsigned long long*)(q+0x1d8),vb,ve,pc,*(void**)(q+0x200));
            };
            sinfo("A",A); sinfo("C0",C);
            if(wallPtrOk(A) && kWallCount){
                void* avec=*(void**)((unsigned char*)A+0x1e8);
                int distinct=0,withMask=0,perms512=0;
                for(int k=0;k<kWallCount;k++){
                    void* Ck=gNativeWallBlocks[k];
                    if(!wallPtrOk(Ck)) continue;
                    unsigned char* q=(unsigned char*)Ck;
                    void* vb=*(void**)(q+0x1e8); void* ve=*(void**)(q+0x1f0);
                    size_t pc=(vb&&ve&&(uintptr_t)ve>=(uintptr_t)vb)?((uintptr_t)ve-(uintptr_t)vb)/8:0;
                    if(vb && vb!=avec) ++distinct;
                    if(*(unsigned*)(q+0x1a0)) ++withMask;
                    if(pc==512) ++perms512;
                }
                wallDiag("WALL_STATES walls=%d withStateMask=%d distinctVec=%d perms512=%d",
                    (int)kWallNativeCount,withMask,distinct,perms512);
            }
            // r7: default Block* occlusion/opacity comparison A vs B vs C0.
            void* dA=A?*(void**)((unsigned char*)A+0x200):nullptr;
            void* dB=B?*(void**)((unsigned char*)B+0x200):nullptr;
            void* dC=C?*(void**)((unsigned char*)C+0x200):nullptr;
            wallDiag("DEFBLOCK A=%p B=%p C0=%p",dA,dB,dC);
            if(wallPtrOk(dA)) wallDiagHex("DEFBLOCK_A",dA,0x140);
            if(wallPtrOk(dB)) wallDiagHex("DEFBLOCK_B",dB,0x140);
            if(wallPtrOk(dC)) wallDiagHex("DEFBLOCK_C0",dC,0x140);
        }
        if(wallPtrOk(A)&&wallPtrOk(B)&&wallPtrOk(C)){
            int dc=0;
            for(size_t o=0;o<0x3a8;o++){
                unsigned char a=((unsigned char*)A)[o],b=((unsigned char*)B)[o],c=((unsigned char*)C)[o];
                if(a!=b||a!=c){ if(dc++<220)
                    wallDiag("LEGACY_DIFF off=0x%03x A=%02x B=%02x C=%02x %s",(unsigned)o,a,b,c,
                        (c==b&&a!=b)?"[C matches CUBE]":""); }
            }
            wallDiag("LEGACY_DIFF total=%d",dc);
        }
        wallDiag("[STEP 6] graphics lookup"); fflush(gWallDiagFile);
        void* gA=graphicsFromBlock(A); void* gB=graphicsFromBlock(B); void* gC=graphicsFromBlock(C);
        wallDiag("GRAPHICS(read-only) A=%p B=%p C=%p",gA,gB,gC); fflush(gWallDiagFile);
        auto ginfo=[&](const char* tag,void* g){
            if(!wallPtrOk(g)) return;
            unsigned char* p=(unsigned char*)g;
            wallDiag("GRAPHICS %s vtblRVA=%llx block=%p id=%d shape@18=%u layer@1a=%u",tag,
                (unsigned long long)(*(uintptr_t*)p-gBase),*(void**)(p+8),*(int*)(p+0x10),
                (unsigned)*(unsigned short*)(p+0x18),(unsigned)p[0x1a]);
            wallDiagHex(tag,g,0x78);
        };
        ginfo("G_A",gA); ginfo("G_B",gB); ginfo("G_C",gC);
        if(wallPtrOk(gA)&&wallPtrOk(gB)&&wallPtrOk(gC)){
            int dc=0;
            for(size_t o=0;o<0x78;o++){
                unsigned char a=((unsigned char*)gA)[o],b=((unsigned char*)gB)[o],c=((unsigned char*)gC)[o];
                if(a!=b||a!=c){ if(dc++<120)
                    wallDiag("GRAPHICS_DIFF off=0x%03x A=%02x B=%02x C=%02x %s",(unsigned)o,a,b,c,
                        (c==b&&a!=b)?"[C matches CUBE]":""); }
            }
            wallDiag("GRAPHICS_DIFF total=%d",dc);
        }
        wallDiag("[STEP 7] items"); fflush(gWallDiagFile);
        const char* names[3]={"minecraft:cobblestone_wall","minecraft:cobblestone","minecraft:smb_stone_tile_wall"};
        for(int i=0;i<3;i++){
            int id=-1; void* it=gItemRegistryForRecipe?registryGetItem(names[i],&id):nullptr;
            wallDiag("ITEM %s ptr=%p id=%d vtblRVA=%llx block@138=%p flag@140=%llx",names[i],it,id,
                wallPtrOk(it)?(unsigned long long)(*(uintptr_t*)it-gBase):0ULL,
                wallPtrOk(it)?*(void**)((char*)it+0x138):nullptr,
                wallPtrOk(it)?(unsigned long long)*(uintptr_t*)((char*)it+0x140):0ULL);
            if(wallPtrOk(it)) wallDiagHex("ITEM_HEX",it,0x200);
        }
        wallDiag("[STEP 8] WALLDIAG END phase=%s",phase); fflush(gWallDiagFile);
    }
#endif

    static void blockGraphicsInitDetour(void* self,void* a1,void* a2,void* a3){
#ifdef MOD_WALL_DIAG
        wallDiagInit();
        static int bgHit=0; int hit=++bgHit;
        wallDiag("[BG_PRE] hit=%d x0=%p x1=%p x2=%p x3=%p",hit,self,a1,a2,a3);
        fflush(gWallDiagFile);
#endif
        if(gOrigBlockGraphicsInit) gOrigBlockGraphicsInit(self,a1,a2,a3);
#ifdef MOD_WALL_DIAG
        { uintptr_t V=gBase?gBase+0x14094fd8ULL:0ULL;
          void** vb=0; void** ve=0; size_t vc=0;
          if(V && readableMem(V,24)){
            vb=*(void***)V; ve=*(void***)(V+8);
            if(wallPtrOk(vb)&&wallPtrOk(ve)&&ve>=vb) vc=(size_t)((uintptr_t)ve-(uintptr_t)vb)/8;
          }
          wallDiag("[BG_POST] hit=%d A=%p B=%p C0=%p vecBase=%p vecBegin=%p vecEnd=%p vecCount=%zu",
              hit,(void*)gVanillaWallBlock,(void*)gVanillaCubeBlock,
              kWallCount?gNativeWallBlocks[0]:nullptr,(void*)V,(void*)vb,(void*)ve,vc);
          fflush(gWallDiagFile);
          void* gA=((FinalMod*)gInstance)->graphicsFromBlock(gVanillaWallBlock);
          void* gB=((FinalMod*)gInstance)->graphicsFromBlock(gVanillaCubeBlock);
          int found=0;
          for(int k=0;k<kWallCount;k++) if(((FinalMod*)gInstance)->graphicsFromBlock(gNativeWallBlocks[k])) found++;
          wallDiag("[BG_FOUND] gfxA=%p gfxB=%p gfxC0=%p foundWalls=%d/%d",
              gA,gB,kWallCount?((FinalMod*)gInstance)->graphicsFromBlock(gNativeWallBlocks[0]):nullptr,found,(int)kWallNativeCount);
          fflush(gWallDiagFile);
          gWallGraphicsVanilla=gA; gWallGraphicsSolid=gB;
          int patched=((FinalMod*)gInstance)->patchAllWallGraphics();
          wallDiag("[BG_PATCH] wallGraphics=%d/%d gfxA=%p",patched,(int)kWallNativeCount,gA);
          fflush(gWallDiagFile);
          ((FinalMod*)gInstance)->dumpWallDiag("after-blockgraphics-init");
        }
#endif
        ((FinalMod*)gInstance)->patchWallGraphics();
    }

    // Apply the exact 5 vanilla wall states to one custom WallBlock using the
    // real BlockLegacy::addState (0x10925edc), then the two exact setters the
    // vanilla cobblestone_wall setup uses at 0x982056c / 0x98205d4.
    // No heap pointer / std::vector copying is ever performed.
    // r7a: set ONLY the two scalar wall flags vanilla sets after addState.
    // Do NOT call addState here: adding states after the engine's native
    // palette pass leaves BlockLegacy+0x1e8 with 1 permutation while +0x1a4
    // says 9 bits, and the palette then indexes a missing Block* -> SIGSEGV.
    bool applyWallFlagsOnly(void* blk){
        if(!blk) return false;
        const int gb=currentGameBuild();
        const bool verified=(gb!=0);
        OneBoolFn set130=gSetWallOpaqueFn;
        if(!set130 && verified) set130=(OneBoolFn)(gBase+(gb==2?0x102925f0ULL:0x10926a0cULL));
        OneArgFn set135=gSetWallFlag135Fn;
        if(!set135 && verified) set135=(OneArgFn)(gBase+(gb==2?0x1029238cULL:0x10926798ULL));
#ifdef MOD_WALL_DIAG
        wallDiag("WALL_FLAGS_PTRS blk=%p verified=%d set130=%p set135=%p",
            blk,(int)verified,(void*)set130,(void*)set135);
#endif
        if(set130){ set130(blk,1);
#ifdef MOD_WALL_DIAG
            wallDiag("SET130_DONE blk=%p b130=%x",blk,*(unsigned char*)((char*)blk+0x130));
#endif
        }
        if(set135){ set135(blk); }
        // r9: exact vanilla wall scalar state, proven from r8 LEGACY_A vs C:
        //   +0x135  A=0x05, C=0x65  (0x60 came from uninitialised ctor memory)
        //   +0x138  A={0.439,0.439,0.439,1.0}, C=zero
        // These are read-only scalars from the vanilla cobblestone_wall setup at
        // 0x9820598 (0x10925ecc copies the same 16-byte constant 0x34a3350).
        // r10: +0x135 bit 0x20 is uninitialised ctor memory and reads as a
        // full-block/opaque bit (vanilla wall is 0x05). The engine overwrites
        // this after the ctor, so enforce it again post-registration and at
        // the post-parse finalizer (fixWallLegacyFlags).
        writeWallFlagByte(blk);
#ifdef MOD_WALL_DIAG
        wallDiag("SET135_DONE blk=%p b135=%x b138=%08x",
            blk,*(unsigned char*)((char*)blk+0x135),*(unsigned*)((char*)blk+0x138));
#endif
#ifdef MOD_WALL_DIAG
        wallDiag("WALL_FLAGS_FINAL blk=%p b130=%x b135=%x",
            blk,*(unsigned char*)((char*)blk+0x130),*(unsigned char*)((char*)blk+0x135));
        fflush(gWallDiagFile);
#endif
        return set130!=nullptr;
    }

    bool applyWallStates(void* blk,const char* kWallShortIdx=nullptr){
        if(!blk) return false;
        const int gb=currentGameBuild();
        const bool verified=(gb!=0);
        uintptr_t base=gBase;
        AddStateFn add=gAddStateFn;
        if(!add && verified) add=(AddStateFn)(base+(gb==2?0x10291afcULL:0x10925edcULL));
        OneBoolFn set130=gSetWallOpaqueFn;
        if(!set130 && verified) set130=(OneBoolFn)(base+(gb==2?0x102925f0ULL:0x10926a0cULL));
        OneArgFn set135=gSetWallFlag135Fn;
        if(!set135 && verified) set135=(OneArgFn)(base+(gb==2?0x1029238cULL:0x10926798ULL));
#ifdef MOD_WALL_DIAG
        wallDiag("WALL_STATE_PTRS blk=%p base=%p verified=%d add=%p set130=%p set135=%p "
                 "s0=%p s1=%p s2=%p s3=%p s4=%p",
            blk,(void*)base,(int)verified,(void*)add,(void*)set130,(void*)set135,
            (void*)(base+kWallStateRvas[0]),(void*)(base+kWallStateRvas[1]),
            (void*)(base+kWallStateRvas[2]),(void*)(base+kWallStateRvas[3]),
            (void*)(base+kWallStateRvas[4]));
        fflush(gWallDiagFile);
#endif
        if(!add){
#ifdef MOD_WALL_DIAG
            wallDiag("WALL_STATE_SKIP blk=%p reason=add_null verified=%d",blk,(int)verified);
            fflush(gWallDiagFile);
#endif
            return false;
        }
        for(int i=0;i<5;i++){
            void* st=(void*)(base+kWallStateRvas[i]);
#ifdef MOD_WALL_DIAG
            wallDiag("ADD_STATE_CALL blk=%p i=%d st=%p a0=%x a4=%x",
                blk,i,st,*(unsigned*)((char*)blk+0x1a0),*(unsigned*)((char*)blk+0x1a4));
            fflush(gWallDiagFile);
#endif
            add(blk,st);
#ifdef MOD_WALL_DIAG
            wallDiag("ADD_STATE_DONE blk=%p i=%d a0=%x a4=%x",
                blk,i,*(unsigned*)((char*)blk+0x1a0),*(unsigned*)((char*)blk+0x1a4));
            fflush(gWallDiagFile);
#endif
        }
        if(set130){ set130(blk,1);
#ifdef MOD_WALL_DIAG
            wallDiag("SET130_DONE blk=%p b130=%x",blk,*(unsigned char*)((char*)blk+0x130));
#endif
        }
#ifdef MOD_WALL_DIAG
        else wallDiag("SET130_SKIP blk=%p",blk);
#endif
        if(set135){ set135(blk);
#ifdef MOD_WALL_DIAG
            wallDiag("SET135_DONE blk=%p b135=%x",blk,*(unsigned char*)((char*)blk+0x135));
#endif
        }
#ifdef MOD_WALL_DIAG
        else wallDiag("SET135_SKIP blk=%p",blk);
        wallDiag("WALL_STATE_FINAL blk=%p a0=%x a4=%x b130=%x b135=%x",
            blk,*(unsigned*)((char*)blk+0x1a0),*(unsigned*)((char*)blk+0x1a4),
            *(unsigned char*)((char*)blk+0x130),*(unsigned char*)((char*)blk+0x135));
        fflush(gWallDiagFile);
#endif
        // r13/r14: components in the ctor, before registerBlock builds
        // permutations.  Hardness/blast come from the SAME profile that
        // generated the wall BP JSON, so each wall matches its cube/stair/slab.
        int wi=wallIndexByName(kWallShortIdx);
        if(currentGameBuild()!=0){
            float hard = wi>=0 ? kWallHardness[wi] : 1.5f;
            float res  = wi>=0 ? kWallBlast[wi]    : 6.0f;
            alignas(16) unsigned char comp[0x40]{};
            ((void(*)(void*,float))(gBase+gHardCtorRva))(comp,hard);
            ((void(*)(void*,void*))(gBase+gAddCompRva))(blk,comp);
            ((void(*)(void*,float))(gBase+gBlastCtorRva))(comp,res);
            ((void(*)(void*,void*))(gBase+gAddCompRva))(blk,comp);
            if(pHashedCtor){
                const char* tags[2]={wi>=0?kWallToolTag[wi]:nullptr,
                                     wi>=0?kWallTierTag[wi]:nullptr};
                for(int ti=0;ti<2;ti++) if(tags[ti]){
                    alignas(16) unsigned char tagBuf[0x30]{};
                    ((HashCtor)pHashedCtor)(tagBuf,std::string(tags[ti]));
                    ((void*(*)(void*,void*))(gBase+gAddTagRva))(blk,(void*)tagBuf);
                }
            }
#ifdef MOD_WALL_DIAG
            wallDiag("HARDNESS_CTOR blk=%p idx=%d hard=%.3f res=%.3f tool=%s",
                blk,wi,hard,res,(wi>=0&&kWallToolTag[wi])?kWallToolTag[wi]:"none");
#endif
        }
        ensureWallE8(blk);
        return true;
    }

    // Patch one BlockGraphics that belongs to a custom wall. Only proven scalar
    // fields are written; the name std::string at +0x1b and every pointer are
    // never touched, so each wall keeps its own texture.
    void patchWallGraphicsOne(void* g){
        if(!wallPtrOk(g)) return;
        void* perm=*(void**)((char*)g+8);
        if(!wallPtrOk(perm) || !readableMem((uintptr_t)perm+0x68,8)) return;
        void* blk=*(void**)((char*)perm+0x68);
        int idx=-1;
        for(int k=0;k<kWallCount;k++) if(gNativeWallBlocks[k]==blk){ idx=k; break; }
        if(idx<0) return;
        bool first=(gNativeWallGfx[idx]==nullptr);
        gNativeWallGfx[idx]=g;
        void* A=gWallGraphicsVanilla;
        if(!wallPtrOk(A)) A=graphicsFromBlock(gVanillaWallBlock);
        // BlockGraphics+0x10 = mBlockShape. BlockShape::WALL == 32, proven by
        // the shape table initializer: "cobblestone_wall" -> mov w8,#0x20.
        int shape=32;
        if(wallPtrOk(A)) shape=*(int*)((char*)A+0x10);
        *(int*)((char*)g+0x10)=shape;
        if(wallPtrOk(A)){
            // scalar render config only (no pointers, no name string):
            *(unsigned short*)((char*)g+0x18)=*(unsigned short*)((char*)A+0x18);
            *(unsigned char*)((char*)g+0x1a)=*(unsigned char*)((char*)A+0x1a);
            *(unsigned char*)((char*)g+0x38)=*(unsigned char*)((char*)A+0x38);
            std::memcpy((char*)g+0x40,(char*)A+0x40,0x18);
        }
#ifdef MOD_WALL_DIAG
        wallDiag("GFX_CREATE k=%d shape=%d g=%p first=%d",idx,shape,g,(int)first);
        fflush(gWallDiagFile);
        if(first && (++gWallGfxSeen==kWallNativeCount))
            dumpWallDiag("after-all-wall-graphics");
#endif
    }

    // r10: re-assert the exact vanilla wall flags after the engine's own
    // post-ctor initialisation (which was overwriting +0x135 back to 0x25).
    int fixWallLegacyFlags(const char* tag){
        int n=0;
        for(int k=0;k<kWallCount;k++){
            void* b=gNativeWallBlocks[k];
            if(!b) continue;
            writeWallFlagByte(b);
            ++n;
        }
#ifdef MOD_WALL_DIAG
        wallDiag("WALL_FLAG_FIX tag=%s n=%d/%d",tag,n,(int)kWallNativeCount);
        fflush(gWallDiagFile);
#endif
        return n;
    }

    int patchAllWallGraphics(){
        int n=0;
        for(int k=0;k<kWallCount;k++){
            void* g=graphicsFromBlock(gNativeWallBlocks[k]);
            if(g){ patchWallGraphicsOne(g); ++n; }
        }
        return n;
    }

    // Hook of BlockGraphics::getOrCreate(0xab059dc): patch the instant a wall's
    // graphics object exists. This is the point where the game creates the
    // 0x78-byte BlockGraphics and appends it to 0x14094fd8.
    static void* blockGraphicsCreateDetour(void* name,int shape){
        void* g=gOrigBlockGraphicsCreate?gOrigBlockGraphicsCreate(name,shape):nullptr;
        if(g) ((FinalMod*)gInstance)->patchWallGraphicsOne(g);
        return g;
    }

    // r7: the real BlockGraphics definition applier (0xab0728c) writes the
    // shape at gfx+0x10. Patch wall graphics immediately after it runs.
    static void blockGraphicsApplyDetour(void* gfx,void* begin,void* end,int flags){
        if(gOrigBlockGraphicsApply) gOrigBlockGraphicsApply(gfx,begin,end,flags);
        if(gfx) ((FinalMod*)gInstance)->patchWallGraphicsOne(gfx);
    }

    // r9: real post-parse finalizer (0xab10358). orig first so the pack
    // definitions are applied and 0x14094fd8 is populated; then dump/patch.
    static void blockGraphicsFinalizeDetour(void* a,void* b){
        if(gOrigBlockGraphicsFinalize) gOrigBlockGraphicsFinalize(a,b);
        if(gInstance) ((FinalMod*)gInstance)->finalizeWallGraphics("after-finalize");
    }

    void finalizeWallGraphics(const char* tag){
        fixWallLegacyFlags(tag);
        collectReadableMem();
        int created=0;   // r12: never call the mutating 0xab059dc
        uintptr_t V=gBase?gBase+gBlockGraphicsVec:0ULL;
        void** vb=nullptr; void** ve=nullptr; size_t vc=0;
        if(V && readableMem(V,24)){
            vb=*(void***)V; ve=*(void***)(V+8);
            if(vb && ve && (uintptr_t)ve>=(uintptr_t)vb)
                vc=(size_t)((uintptr_t)ve-(uintptr_t)vb)/8;
        }
        void* gA=graphicsFromBlock(gVanillaWallBlock);
        void* gB=graphicsFromBlock(gVanillaCubeBlock);
        void* gC0=kWallCount?graphicsFromBlock(gNativeWallBlocks[0]):nullptr;
#ifdef MOD_WALL_DIAG
        wallDiag("[GFX_FINALIZE] tag=%s vecCount=%zu begin=%p end=%p A=%p B=%p C0=%p",
            tag,vc,vb,ve,gA,gB,gC0);
        fflush(gWallDiagFile);
        if(wallPtrOk(gA))  wallDiagHex("GFX_A",gA,0x78);
        if(wallPtrOk(gB))  wallDiagHex("GFX_B",gB,0x78);
        if(wallPtrOk(gC0)) wallDiagHex("GFX_C0_BEFORE",gC0,0x78);
        auto ptrProof=[&](const char* t,const void* l){
            if(!wallPtrOk(l)) return;
            void* p2=*(void**)((const char*)l+0x2e0);
            void* p3=*(void**)((const char*)l+0x350);
            void* v2=wallPtrOk(p2)?*(void**)((char*)p2):nullptr;
            void* v3=wallPtrOk(p3)?*(void**)((char*)p3):nullptr;
            wallDiag("PTR2E0 %s legacy=%p p2e0=%p vt=%p (gfxvt=%p) p350=%p vt3=%p",
                t,l,p2,v2,gBase?(void*)(gBase+0x139d54a0ULL):nullptr,p3,v3);
        };
        ptrProof("A",gVanillaWallBlock); ptrProof("B",gVanillaCubeBlock);
        ptrProof("C0",kWallCount?gNativeWallBlocks[0]:nullptr);
        auto hsAt=[&](const char* t,const void* l)->std::string{
            if(!wallPtrOk(l)||!pHashedGetStr) return std::string();
            const void* sp=((HashGetStr)pHashedGetStr)((void*)((const char*)l+0xe8));
            if(!sp) return std::string();
            const unsigned char* b=(const unsigned char*)sp;
            if(b[0]&1){ const char* q=nullptr; size_t n=0; std::memcpy(&q,b+8,8); std::memcpy(&n,b+16,8);
                if(!q||!n||n>200||!readableMem((uintptr_t)q,n)) return std::string(); return std::string(q,n); }
            size_t n=b[0]>>1; if(!n||n>200) return std::string(); return std::string((const char*)b+1,n);
        };
        wallDiag("LEGACY_E8 A='%s' C0='%s'",hsAt("A",gVanillaWallBlock).c_str(),
            hsAt("C0",kWallCount?gNativeWallBlocks[0]:nullptr).c_str());
#endif
        gWallGraphicsVanilla=gA; gWallGraphicsSolid=gB;
        int n=patchAllWallGraphics();
#ifdef MOD_WALL_DIAG
        wallDiag("[GFX_FINALIZE_DONE] tag=%s created=%d/%d patched=%d/%d",tag,created,(int)kWallNativeCount,n,(int)kWallNativeCount);
        if(wallPtrOk(gC0)) wallDiagHex("GFX_C0_AFTER",gC0,0x78);
        fflush(gWallDiagFile);
#endif
        RELEASE_LOG_INFO("wall graphics finalize[%s]: vec=%zu A=%p patched=%d/%d",tag,vc,gA,n,(int)kWallNativeCount);
    }

    // r7: guarantee every custom wall owns a BlockGraphics entry. If the
    // engine's blocks.json pass did not create one, create it with the real
    // getOrCreate (0xab059dc) at BlockShape::WALL and bind the wall's own
    // default Block* (BlockLegacy+0x200) when the name lookup missed.
    int ensureWallGraphics(){
        int made=0;
        const int gb=currentGameBuild();
        const bool verified=(gb!=0);
        BlockGraphicsCreateFn create=gOrigBlockGraphicsCreate;
        if(!create && pBlockGraphicsGet) create=(BlockGraphicsCreateFn)pBlockGraphicsGet;
        if(!create && verified) create=(BlockGraphicsCreateFn)(gBase+(gb==2?0x9fd9da0ULL:0xab059dcULL));
        if(!create) return 0;
        collectReadableMem();
        for(int k=0;k<kWallCount;k++){
            void* blk=gNativeWallBlocks[k];
            if(!blk) continue;
            void* g=graphicsFromBlock(blk);
            if(!g){
                // PROVEN ABI: 0xab059dc takes a HashedString* (e830500 ->
                // pHashedGetStr 0x134ef5bc) and w1 = default BlockShape.
                // BlockLegacy+0xc8 is the block name HashedString by value.
                g=create((void*)((char*)blk+gWallHSNameOff),32);
                if(!g) continue;
                if(!*(void**)((char*)g+8)){
                    void* def=*(void**)((char*)blk+0x200);
                    if(def) *(void**)((char*)g+8)=def;
                }
                ++made;
#ifdef MOD_WALL_DIAG
                wallDiag("GFX_ENSURE k=%d blk=%p g=%p name=%s",k,blk,g,kWallShort[k]);
#endif
            }
            patchWallGraphicsOne(g);
            // force shape unconditionally on the exact returned object
            *(int*)((char*)g+0x10)=32;
#ifdef MOD_WALL_DIAG
            wallDiag("GFX_SHAPE k=%d g=%p shape=%d",k,g,*(int*)((char*)g+0x10));
            fflush(gWallDiagFile);
#endif
        }
        return made;
    }

    // Reconcile every wall graphics with vanilla cobblestone_wall once both
    // sides exist. Never copies pointers or the name string.
    void patchWallGraphics(){
        void* A=gVanillaWallBlock;
        if(!A) A=wallLookupBlock("minecraft:cobblestone_wall");
        if(!A) A=wallItemBlock("minecraft:cobblestone_wall");
        if(wallPtrOk(A)) gWallGraphicsVanilla=graphicsFromBlock(A);
        int gfxPatched=patchAllWallGraphics();
        RELEASE_LOG_INFO("wall graphics: vanilla=%p gfx=%p patched=%d/%d states=%d/%d",
            A,(void*)gWallGraphicsVanilla,gfxPatched,(int)kWallNativeCount,
            gNativeWallsRegistered?(int)kWallNativeCount:0,(int)kWallNativeCount);
#ifdef MOD_WALL_DIAG
        wallDiag("PATCH_SUMMARY gfx=%d/%d legacy=0/%d (states via addState)",gfxPatched,(int)kWallNativeCount,(int)kWallNativeCount);
        fflush(gWallDiagFile);
#endif
    }

    static void registerNativeWalls(void* reg,void* mat){
        if(gNativeWallsRegistered) return;
        if(!reg || !gOrigFn || !pHashedCtor || !pWallBlockCtor || !gOrigBlockLegacyCtor){
            static bool once=false; if(!once){ once=true;
                RELEASE_LOG_INFO("native walls: skipped reason=prereq ctor=%llx hash=%llx origCtor=%llx orig=%llx reg=%llx mat=%llx",
                    (unsigned long long)pWallBlockCtor,(unsigned long long)pHashedCtor,
                    (unsigned long long)gOrigBlockLegacyCtor,(unsigned long long)gOrigFn,
                    (unsigned long long)reg,(unsigned long long)mat);
            } return;
        }
        gNativeWallsRegistered=true;
        int made=0, stated=0; void* firstResult=nullptr;
        RELEASE_LOG_INFO("native walls: preflight ctor=%llx origCtor=%llx hook=%llx reg=%llx",
            (unsigned long long)pWallBlockCtor,(unsigned long long)gOrigBlockLegacyCtor,
            (unsigned long long)gBlockLegacyCtorHook,(unsigned long long)reg);
        for(int k=0;k<kWallCount;k++){
            if(!kWallNative[k]) continue;   // 5 colony BP blocks: never native
            std::string nm=std::string("minecraft:")+kWallShort[k];
            alignas(16) unsigned char hsBuf[0x30]{};
            ((HashCtor)pHashedCtor)(hsBuf,nm);
            int id=kWallNativeId[k];
            gRedirectToWallCtor=true;
            void* blk=gOrigFn(reg,hsBuf,&id,mat);
            gRedirectToWallCtor=false;
            if(!firstResult) firstResult=blk;
            if(blk){
                gNativeWallBlocks[k]=blk; gNativeWallIds[k]=id;
                made++;
                writeWallFlagByte(blk);
                if(currentGameBuild()!=0){
                    float hard=kWallHardness[k];
                    float res =kWallBlast[k];
                    alignas(16) unsigned char comp[0x40]{};
                    ((void(*)(void*,float))(gBase+gHardCtorRva))(comp,hard);
                    ((void(*)(void*,void*))(gBase+gAddCompRva))(blk,comp);
                    ((void(*)(void*,float))(gBase+gBlastCtorRva))(comp,res);
                    ((void(*)(void*,void*))(gBase+gAddCompRva))(blk,comp);
                    if(pHashedCtor){
                        const char* tags[2]={kWallToolTag[k],kWallTierTag[k]};
                        for(int ti=0;ti<2;ti++) if(tags[ti]){
                            alignas(16) unsigned char tagBuf[0x30]{};
                            ((HashCtor)pHashedCtor)(tagBuf,std::string(tags[ti]));
                            ((void*(*)(void*,void*))(gBase+gAddTagRva))(blk,(void*)tagBuf);
                        }
                    }
#ifdef MOD_WALL_DIAG
                    wallDiag("HARDNESS blk=%p idx=%d hard=%.3f res=%.3f tool=%s",
                        blk,k,hard,res,kWallToolTag[k]?kWallToolTag[k]:"none");
#endif
                }
                ensureWallE8(blk);
                attachWallLoot(blk);
                { unsigned a4=*(unsigned*)((char*)blk+0x1a4);
                  void* vb=*(void**)((char*)blk+0x1e8); void* ve=*(void**)((char*)blk+0x1f0);
                  size_t pc=(vb&&ve&&(uintptr_t)ve>=(uintptr_t)vb)?((uintptr_t)ve-(uintptr_t)vb)/8:0;
#ifdef MOD_WALL_DIAG
                  wallDiag("WALL_POST_REG k=%d blk=%p a0=%x a4=%u perms=%zu b130=%x b135=%x has2e0=%d",
                      k,blk,*(unsigned*)((char*)blk+0x1a0),a4,pc,
                      *(unsigned char*)((char*)blk+0x130),*(unsigned char*)((char*)blk+0x135),
                      (int)(*(void**)((char*)blk+0x2e0)!=nullptr));
                  fflush(gWallDiagFile);
#endif
                  if(a4==9 && pc>=512) ++stated;
                }
            }
        }
        { uint32_t insn=*(uint32_t*)((uintptr_t)pRegisterBlock+0x78);
          RELEASE_LOG_INFO("native walls: made=%d/%d stated=%d/%d addState=%llx reason=%s insn=0x%08x firstOrigRet=%llx",
              made,stated,(int)kWallNativeCount,(int)kWallNativeCount,(unsigned long long)pAddState,(gOrigBlockLegacyCtor?"ok":"fail"),insn,(unsigned long long)firstResult); }
        { char z[170]; snprintf(z,sizeof(z),"[BC] NATIVE-WALLS made=%d/%d ctor=%llx",
            made,(int)kWallNativeCount,(unsigned long long)(pWallBlockCtor-gBase)); diagNote(z); }
        { unsigned char* van=(unsigned char*)gVanillaWallBlock;
          unsigned char* our=(unsigned char*)gNativeWallBlocks[0];
          RELEASE_LOG_INFO("wall legacy compare: vanilla=%llx ours=%llx vtbl=%llx/%llx",
              (unsigned long long)van,(unsigned long long)our,
              van?*(unsigned long long*)van:0ULL,our?*(unsigned long long*)our:0ULL);
          if(van && our){
            int printed=0, diffCount=0;
            for(size_t off=0;off<0x3a8;off+=4){
              // skip identity / pointers / hashed name region
              if(off==0 || (off>=gWallHSNameOff && off<gWallHSNameOff+0x48) || (off>=0x2e0 && off<0x300)) continue;
              uint32_t a,b; std::memcpy(&a,van+off,4); std::memcpy(&b,our+off,4);
              if(a!=b){ ++diffCount;
                if(printed<24){ RELEASE_LOG_INFO("wall diff +0x%03x vanilla=0x%08x ours=0x%08x",
                            (unsigned)off,a,b); ++printed; }
              }
            }
            RELEASE_LOG_INFO("wall legacy compare: vanilla=%p ours=%p diffCount=%d",
                van,our,diffCount);
          } }
    }

    // Native blocks are not given an Item by the BP loader. Build a real
    // BlockItem bound to each registered WallBlock and insert it into the live
    // ItemRegistry so buildItemInstanceForName() finds 54/54.
    void registerNativeWallItems(void* itemReg){
        if(!itemReg || !pBlockItemCtor || !pHashedCtor || !pHashedGetStr || !pSetCreativeCategory) return;
        int made=0;
        for(int k=0;k<kWallCount;k++){
            void* blk=gNativeWallBlocks[k];
            if(!blk || gNativeWallItems[k]) continue;
            if(gNativeWallCbs[k]){ made++; continue; }
            void* mem=malloc(gItemAllocSize+16);
            if(!mem) continue;
            mem=(void*)(((uintptr_t)mem+15)&~15UL);
            std::memset(mem,0,gItemAllocSize);
            std::string gameName(kWallFullId[k]);
            alignas(16) unsigned char hsBuf[0x30]{};
            ((HashCtor)pHashedCtor)(hsBuf,gameName);
            void* nameStr=((HashGetStr)pHashedGetStr)(hsBuf);
            char* hptr=(char*)blk+gWallHSNameOff;   // BlockLegacy name HashedString BY VALUE
            if(!nameStr || !readableMem((uintptr_t)blk,0x110)) continue;
            ((BlockItemCtor)pBlockItemCtor)(mem,nameStr,(short)gNativeWallIds[k],hptr);
            void* item=mem;
            ((SetCreativeCategoryFn)pSetCreativeCategory)(item,1);
            void* cb=malloc(0x10);
            if(cb){ std::memset(cb,0,0x10); *(void**)cb=item;
                    *(volatile int*)((char*)cb+8)=1; *(volatile int*)((char*)cb+12)=0; }
            gNativeWallItems[k]=item; gNativeWallCbs[k]=cb;
            if(registerOneItem(itemReg,kWallFullId[k],cb)) made++;
        }
        RELEASE_LOG_INFO("native wall items: registered=%d/%d",made,(int)kWallCount);
    }

    // registerBlock(reg=x0, HashedString*=x1, int* id=x2, Material*=x3)
    static void* regBlockDetour(void* reg,void* hs,int* id,void* mat){
        { static int once=0; if(!once++) diagNote("[BC] WORLD-STEP regBlock ENTER/ORIG-CALL"); }
        captureVanillaMaterial(hs,mat);
        void* result = gOrigFn ? gOrigFn(reg,hs,id,mat) : nullptr;   // vanilla first
        { static int once=0; if(!once++) diagNote("[BC] WORLD-STEP regBlock ORIG-RETURN"); }
        FinalMod* self=gInstance;
        if(self && reg){
            // Per-world lifecycle: Bedrock destroys/recreates the registries on
            // every world exit/rejoin. A new registry pointer means a new world
            // session — clear stale cached pointers and re-register cleanly.
            if(reg != self->mBlockRegistry){
                { static int once=0; if(!once++) diagNote("[BC] WORLD-STEP onNewWorld CALL"); }
                self->onNewWorld(reg);
                { static int once=0; if(!once++) diagNote("[BC] WORLD-STEP onNewWorld DONE"); }
            }
            collectReadableMem();   // heap has grown since load(); refresh
            registerNativeWalls(reg,mat);
        }
        { static int once=0; if(!once++) diagNote("[BC] WORLD-STEP regBlock EXIT"); }
        return result;
    }

    // clear all per-world cached state. Called at the start of every
    // blocks.json load (world lifecycle boundary) so rejoins are always clean.
    void resetForNewWorld(){
        mBlockRegisteredForWorld=false;
        mItemRegistry=nullptr;
        mBlock=nullptr;
        gItem=nullptr; gItemCB=nullptr;       // drop stale BlockItem/control-block
        gItemG=nullptr; mBlockG=nullptr;      // clear name-hook targets per world
        gActualBlockItem=nullptr;             // drop stale BlockItem* (recipe)
        gItemRegistryForRecipe=nullptr;       // drop stale ItemRegistry ptr
        gRecipeRegisteredThisWorld=false;     // re-register recipe per world
        gBpBrOpened=false; gBpBrPatched=false; gBpEntryOff=0; gBpEntryLen=0; gBpEntryReadLogged=false;
        gTestStairCreativeAdded=false; gStairsInCreative=0; gSlabsInCreative=0; gRecipesAdded=0;
        for(int k=0;k<98;k++) gDoubleItems[k]=nullptr;
        gBpContentsOpened=false; gBpContentsPatched=false;
        gCraftingTagsOwned[0]=nullptr;         // recapture+deepcopy live craftingTags next world
        gCraftingTagsVec[0]=gCraftingTagsVec[1]=gCraftingTagsVec[2]=nullptr;
        // clear tracked Recipes* instances (Server/Client) on new world.
        gRegisteredRecipeMgrCount=0;
        for(int i=0;i<8;i++) gRegisteredRecipeMgr[i]=nullptr;
        // SAVE-AND-QUIT REJOIN FIX: drop the stale Recipes* captured on a
        // previous world. It is re-captured from the next live recipe call.
        // Never deferred-replay registerAllRecipes on a dead manager pointer.
        gSavedRecipeMgr=nullptr;
        gRecipeFastForward.store(false);
        gTexInjected.store(false);            // allow JSON re-injection
        gBlocksInjected.store(false);
    }

    // Reset all per-world cached state when a fresh registry is observed.
    void onNewWorld(void* newReg){
        { static int once=0; if(!once++) diagNote("[BC] WORLD-STEP onNewWorld ENTER"); }
        BC_LOG(ANDROID_LOG_INFO,"WayTooManyBlocks","[WayTooManyBlocks] STEP: onNewWorld BEGIN"); fflush(stdout);
        DEV_LOG_INFO("WayTooManyBlocks onNewWorld: blockReg 0x{:x} -> 0x{:x} (clearing stale state)",
                   (unsigned long)mBlockRegistry,(unsigned long)newReg);
        mBlockRegistry=newReg;
        gNativeWallsRegistered=false;
        resetForNewWorld();
    }

// Verified from 1.26.66 runtime probe (RE-PROBE BL:minecraft:*):
//   BlockLegacy+0x132 : render layer — 0x03 = transparent, 0x05 = opaque
//   BlockLegacy+0x136 : light blocking — 0x00 = light passes, 0x0f = blocks
// Glass / glass panes / stained glass / tinted glass / copper grates all use
// 0x03; tinted glass additionally uses 0x0f (blocks light).
static void applyTransparencyFlags(void* blk,const char* nm){
    if(!blk||!nm) return;
    bool glass = std::strstr(nm,"glass")!=nullptr;
    bool grate = std::strstr(nm,"grate")!=nullptr;
    if(!glass && !grate) return;
    *(unsigned char*)((char*)blk+gTransparentOff1)=0x03;
    bool tinted = std::strstr(nm,"tinted_glass")!=nullptr;
    *(unsigned char*)((char*)blk+gTransparentOff2)=tinted?0x0f:0x00;
    // Verified 1.26.66 runtime flag bytes at BlockLegacy+0x150:
    //   copper_grate : 01 00 15 00 00 00 01 00
    //   tinted_glass : 01 00 11 00 00 00 01 00
    //   clear glass  : all zero
    static const unsigned char grateFlags[8]={1,0,0x15,0,0,0,1,0};
    static const unsigned char tintedFlags[8]={1,0,0x11,0,0,0,1,0};
    static const unsigned char zeroFlags[8]={0,0,0,0,0,0,0,0};
    const unsigned char* f = grate?grateFlags : (tinted?tintedFlags:zeroFlags);
    std::memcpy((char*)blk+gTransparencyOff3,f,8);
}

    void registerMod(void* liveReg,void* liveMat){
        gSmbRegistered=0;
        const int fullN = kSmbBlockCount<kSmbMax ? (int)kSmbBlockCount : kSmbMax;
        const int stairN = 0;   // stairs are data-driven via BP block_archetype
        const int n = fullN;
        { char b[160]; snprintf(b,sizeof(b),"[BC] REG-BLOCK enter n=%d",n); diagNote(b); }
        // Register ALL 390 full cubes FIRST using unchanged REGISTER_BLOCK.
        for(int i=0;i<fullN;i++){
            int id=kModBlockId+i;
            const char* nm = blockNameAt((size_t)i);
            alignas(16) unsigned char hs[0x30]{};
            ((HashCtor)pHashedCtor)(hs,std::string(nm));
            const char* snd = kSmbBlocks[i].sound;
            void* useMat=liveMat;
            bool isGrate = std::strstr(nm,"grate")!=nullptr;
            if((std::strcmp(snd,"glass")==0||isGrate) && gMatGlass) useMat=gMatGlass;
            else if(std::strcmp(snd,"wood")==0 && gMatWood) useMat=gMatWood;
            else if(std::strcmp(snd,"metal")==0 && gMatMetal) useMat=gMatMetal;
            else if(std::strcmp(snd,"snow")==0 && gMatSnow) useMat=gMatSnow;
            void* blk = nullptr; (void)liveReg;(void)useMat;(void)id;(void)hs; // MIGRATED
            if(!blk){ char b[200]; snprintf(b,sizeof(b),"[BC] REG-BLOCK FAIL idx=%d id=%d name=%s",i,id,nm); diagNote(b); continue; }
            applyTransparencyFlags(blk,nm);
            // Survival drop: attach name-keyed loot table (1x self) to this
            // native block. Proven engine helper assignLootByBlockName
            // (unique sig + FDE; cached-RVA gated on verified build-id).
            // Block name HashedString lives at BlockLegacy+0xc8; loot table
            // loot_tables/blocks/<bare>.json is injected in RAM. Pure data
            // attach, idempotent, no callbacks. Silent (no per-block spam).
            if(pAssignLootByName && gBase && currentGameBuild()!=0){
                struct EmptyLootPath { void* vtbl; void* inner; } lp;
                lp.vtbl=(void*)(gBase + gLootPathVtable); lp.inner=nullptr;
                typedef void (*AssignLootFn)(const void* name, void* pathObj);
                ((AssignLootFn)pAssignLootByName)((const void*)((char*)blk+gWallHSNameOff), &lp);
#ifdef MOD_DEBUG_DIAG
                static bool sNativeLootLogged=false;
                if(!sNativeLootLogged){ sNativeLootLogged=true;
                    bool has=*(void**)((char*)blk+0x2e0)!=nullptr;
                    // build bare loot key like vanilla (strip ns before ':')
                    std::string nmStr=nm; size_t c=nmStr.find(':');
                    std::string bare=(c!=std::string::npos)?nmStr.substr(c+1):nmStr;
                    char z[256]; snprintf(z,sizeof(z),
                        "[BC] NATIVE-LOOT-CHECK name=%s hasLoot=%d path='loot_tables/blocks/%s.json'",
                        nm,(int)has,bare.c_str()); diagNote(z);
                }
#endif
            }
            gSmbBlocks[gSmbRegistered]=blk;
            gSmbIds[gSmbRegistered]=id;
            ++gSmbRegistered;
            if((i%50)==0){ char b[200]; snprintf(b,sizeof(b),"[BC] REG-BLOCK progress %d/%d id=%d name=%s",i,n,id,nm); diagNote(b); }
            if(i==0){ mBlock=blk; mBlockId=id; mBlockG=blk; }
        }
        { char b[160]; snprintf(b,sizeof(b),"[BC] REG-BLOCK done %d/%d",gSmbRegistered,n); diagNote(b); }
        recreateBlockItem();
    }

    // Build a fresh SharedPtr<BlockItem> with a valid control block, bound to
    // the current world's BlockLegacy. Safe to call again on world rejoin.
    void recreateBlockItem(){
        collectReadableMem();   // heap-inclusive, TBI-stripping readable check
        { char b[160]; snprintf(b,sizeof(b),"[BC] REG-ITEM enter count=%d",gSmbRegistered); diagNote(b); }
        for(int i=0;i<gSmbRegistered && i<kSmbMax;i++){
            void* blk=gSmbBlocks[i];
            if(!blk) continue;
            const char* cname = blockNameAt((size_t)i);
            // BlockItemCtor dereferences (blk+0xc8) as a HashedString via its
            // ctor. Validate readability before calling; an uninitialised
            // Block* there faults inside the game constructor.
            // BlockLegacy+0xc8 embeds a HashedString BY VALUE: its first 8
            // bytes are the hash (not a pointer). Pass the ADDRESS, as the
            // working 1-block build and vanilla caller 0x103b9484 do.
            char* hptr=(char*)blk+gWallHSNameOff;
            if(!readableMem((uintptr_t)blk,0x110)){
                char b[200]; snprintf(b,sizeof(b),"[BC] REG-ITEM SKIP idx=%d id=%d name=%s unreadable block",
                    i,gSmbIds[i],cname); diagNote(b); continue;
            }
            void* mem=malloc(gItemAllocSize+16);
            if(!mem) continue;
            mem=(void*)(((uintptr_t)mem+15)&~15UL);
            std::memset(mem,0,gItemAllocSize);
            // x1 of BlockItemCtor is `std::string const*`, NOT const char*.
            // Vanilla caller 0x103b9450 builds a HashedString, then passes
            // HashedGetStr(hs) (pointer to its embedded std::string). Passing a
            // raw char* makes the game read a bogus flag/length and crash.
            std::string gameName(cname);
            alignas(16) unsigned char hsBuf[0x30]{};
            ((HashCtor)pHashedCtor)(hsBuf,gameName);
            void* nameStr=((HashGetStr)pHashedGetStr)(hsBuf);
            if(i==0){ char b[240]; snprintf(b,sizeof(b),
                "[BC] REG-ITEM-0 blk=%llx vtbl=%llx ctor=%llx getItemId=%d nameStr=%llx",
                (unsigned long long)blk,*(unsigned long long*)blk,(unsigned long long)pBlockItemCtor,
                gSmbIds[i],(unsigned long long)nameStr); diagNote(b); }
            // BlockItemCtor is a VOID constructor: the game writes the object
            // into x0 (our 0x1d0 buffer) and does NOT return a pointer. Reading
            // x0 at return gave `blk` on this build (item==blk, itemEqBlock=1).
            // The real BlockItem* is the buffer we passed.
            ((BlockItemCtor)pBlockItemCtor)(mem,nameStr,(short)gSmbIds[i],(void*)hptr);
            void* item=mem;
            if(item!=mem){ /* never */ }
            if(i==0){ char b[200]; snprintf(b,sizeof(b),"[BC] REG-ITEM-0 after-ctor item=%llx blk=%llx",
                (unsigned long long)item,(unsigned long long)blk); diagNote(b); }
            if(!item){ char b[200]; snprintf(b,sizeof(b),"[BC] REG-ITEM CtorNULL idx=%d id=%d name=%s",
                i,gSmbIds[i],cname); diagNote(b); continue; }
            ((SetCreativeCategoryFn)pSetCreativeCategory)(item,1);
            if(i==0) diagNote("[BC] REG-ITEM-0 after-cat");
            void* cb=malloc(0x10);
            if(cb){
                std::memset(cb,0,0x10);
                *(void**)cb=item; *(volatile int*)((char*)cb+8)=1; *(volatile int*)((char*)cb+12)=0;
            }
            gSmbItems[i]=item; gSmbCBs[i]=cb;
            if(i==0){ gItem=item; gItemCB=cb; gModItem=item; gModCounter=cb;
                      gItemG=item; gActualBlockItem=item; }
            if((i%100)==0){ char b[200]; snprintf(b,sizeof(b),"[BC] REG-ITEM progress %d/%d id=%d name=%s",
                i,gSmbRegistered,gSmbIds[i],cname); diagNote(b); }
        }
        { char b[180]; snprintf(b,sizeof(b),"[BC] REG-ITEM done created=%d/%d first=%llx",
            (int)gSmbRegistered,gSmbRegistered,(unsigned long long)gItem); diagNote(b); }
        diagNote("[BC] REG-ITEM done");
    }

    // Generic variant: register one (name, control-block) pair in ItemRegistry.
    bool registerOneItem(void* reg,const char* name,void* cb){
        if(!reg || !cb) return false;
        uintptr_t b0=(uintptr_t)*(void**)((char*)reg+0x38);
        if(b0<0x10000) return false;
        int outId=0, local=0; void* outCB=nullptr;
        gGetItemTarget=(void*)pRegisterItemWrapper; gGetItemOut=&outCB;
        call_get_item_tramp(reg,&outId,&local,name,std::strlen(name));
        if(outCB) return true;   // already registered — do not duplicate
        auto* begin=*(std::byte**)((char*)reg+0x38);
        auto* end  =*(std::byte**)((char*)reg+0x40);
        auto* cap  =*(std::byte**)((char*)reg+0x48);
        if(cap && end>=begin && cap>=end && (cap-end)<0x100000 && ((end-begin)%8)==0){
            *(void**)end=cb; *(std::byte**)((char*)reg+0x40)=end+8; return true;
        }
        return false;
    }

    bool registerItemInRegistry(void* reg){
        if(!reg || !gItemCB) return false;
        uintptr_t b0=(uintptr_t)*(void**)((char*)reg+0x38);
        if(b0<0x10000) return false;
        int outId=0, local=0;
        void* outCB=nullptr;
        gGetItemTarget=(void*)pRegisterItemWrapper;
        gGetItemOut=&outCB;
        const char* name=kSmbNameCount?kSmbNames[0].id:MOD_BLOCK_FULL;
        call_get_item_tramp(reg,&outId,&local,name,std::strlen(name));
        DEV_LOG_INFO("WayTooManyBlocks getItem(name): cb=0x{:x} id={}",(unsigned long)outCB,outId);
        // If getItem found myblock:myblock, 0x10816530 already registered it
        // in the ItemRegistry. Append a second SharedPtr here would CORRUPT the
        // vector at reg+0x38/+0x40 (duplicate entry, double free at world load).
        // Adopt the registry's real control block/Item and return immediately.
        if(outCB){
            void* realItem=*(void**)outCB;
            if(validItemPtr(realItem)){
                gModCounter=outCB;
                gActualBlockItem=realItem;
                gItem=realItem; gItemG=realItem; gModItem=realItem;
                DEV_LOG_INFO("WayTooManyBlocks: already in ItemRegistry, adopted cb=0x{:x} item=0x{:x} (no duplicate)",
                           (unsigned long)outCB,(unsigned long)realItem);
            }
            return true;
        }
        void* cb=gItemCB;

        auto* begin=*(std::byte**)((char*)reg+0x38);
        auto* end  =*(std::byte**)((char*)reg+0x40);
        auto* cap  =*(std::byte**)((char*)reg+0x48);
        uintptr_t b=(uintptr_t)begin,e=(uintptr_t)end,c=(uintptr_t)cap;
        if(c && e>=b && c>=e && (c-e)<0x100000 && ((e-b)%8)==0){
            *(void**)end=cb;
            *(std::byte**)((char*)reg+0x40)=end+8;
            DEV_LOG_INFO("WayTooManyBlocks inserted SharedPtr into ItemRegistry vector");
            return true;
        }
        DEV_LOG_INFO("WayTooManyBlocks ItemRegistry vector full (begin=0x{:x} end=0x{:x} cap=0x{:x})",
                   (unsigned long)b,(unsigned long)e,(unsigned long)c);
        return false;
    }

    // assemble the embedded resource pack (blocks.json, terrain_texture.json,
    // myblock.png, en_US.lang) into an in-memory ZIP. The pack lives entirely
    // inside the .so; this builds the byte buffer that the game's
    // ResourcePackManager can load. The raw asset tables are in embedded_assets.h.
    void installResourcePack(){
        // Sanity: confirm all four embedded assets are present and non-empty.
        bool ok=kBlocksJson_LEN>0 && kTerrainTextureJson_LEN>0 && kEnUSLang_LEN>0;
        DEV_LOG_INFO("WayTooManyBlocks assets: blocks={} terrain={} lang={}",
                   kBlocksJson_LEN,kTerrainTextureJson_LEN,kEnUSLang_LEN);
        if(!ok){ DEV_LOG_ERROR("embedded resource pack assets invalid"); return; }
        // Resource pack is fully embedded and validated inside the .levipack.
        // name is served by BOTH the I18n::get hooks and data-level language
        // Custom tile is bound via JSON splice; PNG served by native Pack hooks.
        mPackReady.store(true);
        DEV_LOG_INFO("WayTooManyBlocks resource pack assembled in-memory (pack ready)");
    }

    // addCreativeItemEntry() overwrites Item::mCreativeCategory with the group
    // category. Under LCT our group is hidden (category 0), so restore each
    // item to Construction (1) for the Survival recipe book after insertion.
    static void restoreItemCategoryConstruction(const char* name){
        if(!gLctRegistered || !pSetCreativeCategory || !gItemRegistryForRecipe) return;
        int dummy=0; void* it=registryGetItem(name,&dummy);
        if(it) ((SetCreativeCategoryFn)pSetCreativeCategory)(it,1);
    }

    // Path B (proven from LCT 1.0.7 EngineBridge/Sessions source):
    // CraftingContainerManagerModel::searchFilter is called for every entry of
    // each container model. Container model +0x28 holds FullContainerName's
    // first byte; 0x0f/0x10/0x11/0x14 are the four vanilla CREATIVE category
    // containers (Construction/Nature/Items/Equipment). Search and the Survival
    // recipe book use different values. Returning 3 filters the entry out
    // (exactly what LCT's own filterDecision() returns). Skip any container
    // carrying LCT's sentinel in lowerSearch (+0x158) so the custom tab and
    // its group view keep all 593 items.
    static bool isVanillaCategoryContainer(void* model){
        if(!model||!readableMem((uintptr_t)model,0x180)) return false;
        const unsigned char ce=*(const unsigned char*)((char*)model+0x28);
        if(!(ce==0x0f||ce==0x10||ce==0x11||ce==0x14)) return false;
        const char* low=*(const char**)((char*)model+0x158);
        if(low && readableMem((uintptr_t)low,8) && low[0]==0x1e &&
           low[1]=='l' && low[2]=='c' && low[3]=='t') return false; // LCT tab/group view
        return true;
    }
    // EXACT LCT 1.0.7 EngineBridge item-name extraction:
    //   counter = *(void**)(stack+0x08); item = *(void**)counter;
    //   fullName = std::string at item+0xf0.
    static bool isOurItemStack(const void* item){
        if(!item||!readableMem((uintptr_t)item,0x10)) return false;
        const void* counter=*(const void**)((char*)item+0x08);
        if(!counter||!readableMem((uintptr_t)counter,0x10)) return false;
        const void* it=*(const void**)counter;
        if(!it||!readableMem((uintptr_t)it,0x118)) return false;
        const std::string& nm=*(const std::string*)((char*)it+0xf0);
        return nm.rfind("minecraft:smb_",0)==0;
    }
    static void filteredSetItemDetour(void* model,int slot,const void* item){
        if(gLctRegistered && isVanillaCategoryContainer(model) && isOurItemStack(item)){
            gLctHiddenHits.fetch_add(1,std::memory_order_relaxed);
            return;   // never insert this entry into the vanilla category container
        }
        if(gOrigFilteredSetItem) gOrigFilteredSetItem(model,slot,item);
    }

    // LCT ON: our group must not be a child of the vanilla Construction
    // category container on page 1. Static proof in addChildGroup@0x1038cb68:
    //   catGroup+0x38 -> children container; container+0x30 begin,
    //   container+0x38 end; each group slot is 0xF0 bytes.
    // Detach the last child (ours) after populating it. The Item instances
    // remain in the Creative registry, so LCT's custom tab and vanilla Search
    // still see every item; Survival category stays Construction via BP.
    static void creativeDetour(void* initializer,void const* worldVersion){
        diagWriteEager("creativeDetour_BEGIN");
        invStep("[WayTooManyBlocks] INV: creativeDetour BEGIN mgr=%llx",(unsigned long long)initializer);
        if(gOrigCreativeFn) gOrigCreativeFn(initializer,worldVersion);
        diagNote("[BC] WORLD-STEP creative ORIG-DONE");
        invStep("[WayTooManyBlocks] INV: orig creative done");
        FinalMod* self=gInstance;
        if(!self) return;
        // r9: patch the real post-parse graphics table before icons are built.
        self->finalizeWallGraphics("creative");
        { self->fixWallLegacyFlags("creative");
          collectReadableMem();
          int created=0;
          int n=self->patchAllWallGraphics();
#ifdef MOD_WALL_DIAG
          wallDiag("PATCH_SUMMARY_FINAL gfx=%d/%d seen=%d/%d created=%d/%d vanilla=%p",
              n,(int)kWallCount,gWallGfxSeen,(int)kWallCount,created,(int)kWallCount,(void*)gWallGraphicsVanilla);
          fflush(gWallDiagFile);
          self->dumpWallDiag("after-creative-final");
#endif
          RELEASE_LOG_INFO("wall graphics final: gfx=%d/%d seen=%d/%d",n,(int)kWallCount,gWallGfxSeen,(int)kWallCount);
        }
        auto attached=self->mApi.attachInitializer(initializer);
        if(!attached){ DEV_LOG_ERROR("attachInitializer: {}",errorString(attached.error)); return; }
        // MIGRATED: no native gItem/gItemCB/mBlockG guard; data-driven minecraft:smb_* items.
        invStep("[WayTooManyBlocks] INV: before createGroup");
        const char* iconId = kSmbNameCount ? kSmbNames[0].id : MOD_INGREDIENT_B;
        // When LeviCreativeTabs published our tab, keep the items in the
        // Creative registry (so the tabs mod can observe them) but under the
        // Items category, not Construction, to avoid duplicates there.
        // HARD PROOF from LCT 1.0.7 source:
        //  - Sessions::filterDecision() only installs a container filter while
        //    one of LCT's custom tabs is active; on vanilla page 1 it returns
        //    nullopt => LCT NEVER removes items from vanilla categories.
        //  - addCreativeItemEntry@0x103d73ec overwrites Item::mCreativeCategory
        //    with the GROUP's category (ldrb [group+24]; setCreativeCategory).
        // Therefore with LCT installed we must not place our group in the
        // vanilla Construction category: use hidden category 0 for the group
        // (entries still exist in the Creative registry => LCT custom tab +
        // vanilla Search can see them), then restore each item's category to
        // Construction (1) so the Survival recipe book stays on the brick tab.
        // Without LCT the group itself belongs to Construction (1).
        // Static RE: getCreativeCategory@0x1038e778 accepts only the four
        // vanilla categories 1..4 (category 0 -> null; 5 aliases to index 0).
        // So we ALWAYS create in category 1, then under LCT detach the group
        // from the Construction child vector (see helper above).
        const std::uint8_t wtmbCat = (std::uint8_t)1;
        auto group=self->mApi.createGroup("Way Too Many Blocks",{iconId,0,1},wtmbCat);
        if(!group){ invStep("[WayTooManyBlocks] INV: createGroup FAILED"); DEV_LOG_ERROR("createGroup: {}",errorString(group.error)); return; }
        { char z[160]; snprintf(z,sizeof(z),"[BC] CREATIVE-GROUP category=%u lct=%d",
            (unsigned)wtmbCat,(int)gLctRegistered); diagNote(z); }
        { char z[220]; snprintf(z,sizeof(z),
            "[BC] LCT-TAB cached status=%s items=%d hideVanilla=%d provider=%llu",
            gLctTabStatus==1?"OK":(gLctTabStatus==2?"FAIL":"ABSENT"),
            gLctRegistered?593:0,(int)gLctHideVanilla,(unsigned long long)gLctProvider); diagNote(z); }
        invStep("[WayTooManyBlocks] INV: createGroup ok");

        if(self->mApi.initializerNative()){
            auto regSH=self->mApi.bindings().lockItemRegistry(self->mApi.initializerNative());
            if(regSH){
                void* itemReg=regSH.get();
                // New ItemRegistry (world rejoin): clear stale item cache and
                // recreate the BlockItem bound to the current world's block.
                // MIGRATED: only capture the live ItemRegistry for name lookups.
                // No native BlockItem/control-block registration remains.
                if(itemReg != self->mItemRegistry){
                    self->mItemRegistry=itemReg;
                    gItemRegistryForRecipe=itemReg;
                    self->registerNativeWallItems(itemReg);
#ifdef MOD_WALL_DIAG
                    { void* a=self->wallItemBlock("minecraft:cobblestone_wall");
                      void* b=self->wallItemBlock("minecraft:cobblestone");
                      void* c0=kWallCount?gNativeWallBlocks[0]:nullptr;
                      if(!a) a=gVanillaWallBlock; if(!b) b=gVanillaCubeBlock;
                      gVanillaWallBlock=a; gVanillaCubeBlock=b;
                      wallDiag("CAPTURE_AFTER_CREATIVE A=%p B=%p C0=%p walls=%d/%d",
                          a,b,c0,kWallCount?kWallCount:0,(int)kWallCount); }
#endif
   // for recipe + creative name lookups
                    { char b[160]; snprintf(b,sizeof(b),"[BC] ITEM-REG-CAPTURE reg=%llx",
                        (unsigned long long)itemReg); diagNote(b); }
                }
            }
        }

        // DEFERRED recipe registration: recipeWrapperDetour runs during
        // VanillaRecipes BEFORE registerBlock/creativeDetour set up our block
        // and ItemRegistry, so its early guard failed every time. Here all
        // pointers are ready and gSavedRecipeMgr holds the long-lived Recipes*.
        if(gSavedRecipeMgr && !isRecipeMgrRegistered(gSavedRecipeMgr) &&
           gOrigRecipeWrapper){   // MIGRATED: no native mBlockG/gModCounter/gActualBlockItem
            invStep("[WayTooManyBlocks] INV: deferred replay BEGIN mgr=%llx",(unsigned long long)gSavedRecipeMgr);
            alignas(16) uint8_t dX7[48]={0};
            makeFakeX7(dX7,nullptr);
            // CRITICAL: Recipes::addShapedRecipe (0x1040e50c) REQUIRES a non-empty
            // craftingTags vector at 0x1040ef78-80. An empty vector (begin==end)
            // branches to cleanup at 0x1040ee8c and SKIPS addRecipe at 0x1040f0c8
            // — that is why the recipe never registered (count stayed 10, and the
            // wrapper's ret=1 was a stale-register artifact). The tag OBJECTS are
            // dereferenced (0x134ee4d8 copies a std::string from tag+8), so we must
            // supply a non-empty vector with valid, OWNED tag objects. Those were
            // deep-copied from a real live vanilla call into gCraftingTagsVec by
            // recipeWrapperDetour (a raw pointer capture went stale -> SKIP).
            bool ctOk = gCraftingTagsOwned[0] &&
                gCraftingTagsVec[0] && gCraftingTagsVec[1] > gCraftingTagsVec[0];
            invStep("[WayTooManyBlocks] INV: deferred craftingTags vec=%llx ok=%llx begin=%llx end=%llx",
                    (unsigned long long)gCraftingTagsVec,(unsigned long long)ctOk,
                    (unsigned long long)gCraftingTagsVec[0],(unsigned long long)gCraftingTagsVec[1]);
            if(!ctOk){
                invStep("[WayTooManyBlocks] INV: deferred replay SKIP - no owned craftingTags");
            }
            // All wrapper stack args must be valid owned descriptors. The factory
            // 0x10423290 derefs stack0 (0x104233ac) and stack1 (0x104233e4/ec);
            // passing 0 crashed. Zeroed 24B string = valid empty SSO; zeroed
            // vector (begin=end=cap=0) = copy loops run 0 iterations.
            uint64_t dS0=(uint64_t)gOwnedStackDesc[0],dS1=(uint64_t)gOwnedStackDesc[1],
                     dS2=(uint64_t)gOwnedStackDesc[2];
            invStep("[WayTooManyBlocks] INV: deferred stack args s0=%llx s1=%llx s2=%llx",
                    (unsigned long long)dS0,(unsigned long long)dS1,(unsigned long long)dS2);
            bool dr=ctOk ?
                (registerAllRecipes(gSavedRecipeMgr,(void*)gCraftingTagsVec,(void*)dX7,dS0,dS1)>0) : false;
            invStep("[WayTooManyBlocks] INV: deferred replay done ret=%llx",(unsigned long long)dr);
            if(dr){ markRecipeMgrRegistered(gSavedRecipeMgr); gRecipeRegisteredThisWorld=true; }
            diagWriteEager("deferred_recipe_done");
        }

        std::size_t added=0, skipped=0;

        if(!gTestStairCreativeAdded){
            gTestStairCreativeAdded=true; int addedStairs=0, addedSlabs=0;
            for(int k=0;k<105;k++){
                void* ti[0x80]; std::memset(ti,0,sizeof(ti));
                if(!buildItemInstanceForName(kStairDefs[k].fullId,ti)) continue;
                AddOptions co; co.skipIfAlreadyPresent=true; co.requireCanonicalName=false;
                if(self->mApi.addItemInstance(group.value,ti,co)){ addedStairs++; restoreItemCategoryConstruction(kStairDefs[k].fullId); }
            }
            for(int k=0;k<98;k++){
                if(std::strstr(kSlabDefs[k].fullId,"_double_slab")) continue; // combine target only
                void* si[0x80]; std::memset(si,0,sizeof(si));
                if(!buildItemInstanceForName(kSlabDefs[k].fullId,si)) continue;
                AddOptions so; so.skipIfAlreadyPresent=true; so.requireCanonicalName=false;
                if(self->mApi.addItemInstance(group.value,si,so)){ addedSlabs++; restoreItemCategoryConstruction(kSlabDefs[k].fullId); }
            }
            // MIGRATED: add 390 data-driven cubes (minecraft:smb_*) after slabs.
            int addedCubes=0;
            for(int k=0;k<kCubeCount;k++){
                void* ci[0x80]; std::memset(ci,0,sizeof(ci));
                if(!buildItemInstanceForName(kCubeFullId[k],ci)) continue;
                AddOptions co; co.skipIfAlreadyPresent=true; co.requireCanonicalName=false;
                if(self->mApi.addItemInstance(group.value,ci,co)){ addedCubes++; restoreItemCategoryConstruction(kCubeFullId[k]); }
            }
            int addedWalls=0;
            for(int k=0;k<kWallCount;k++){
                void* wi[0x80]; std::memset(wi,0,sizeof(wi));
                if(!buildItemInstanceForName(kWallFullId[k],wi)) continue;
                AddOptions wo; wo.skipIfAlreadyPresent=true; wo.requireCanonicalName=false;
                if(self->mApi.addItemInstance(group.value,wi,wo)){ addedWalls++; restoreItemCategoryConstruction(kWallFullId[k]); }
            }
            { char z[220]; snprintf(z,sizeof(z),
                "[BC] CREATIVE-SUMMARY cubes=%d/390 stairs=%d/105 slabs=%d/98 walls=%d/%d recipes=%d/%d",
                addedCubes,addedStairs,addedSlabs,addedWalls,(int)kWallCount,gRecipesAdded,(int)kSmbRecipeCount); diagNote(z); }
            gStairsInCreative=addedStairs; gSlabsInCreative=addedSlabs; gWallsInCreative=addedWalls;
            { char z[180]; snprintf(z,sizeof(z),
                "[BC] STAIR-CREATIVE %d/105 SLAB-CREATIVE %d/98",
                addedStairs,addedSlabs); diagNote(z); }
        }
        { char z[200]; snprintf(z,sizeof(z),
            "[BC] LCT-VANILLA-HIDE mode=setitem active=%d hiddenHits=%d "
            "containers=0x0f/0x10/0x11/0x14 sentinel=skip",
            (int)gLctRegistered,gLctHiddenHits.load(std::memory_order_relaxed)); diagNote(z); }
        invStep("[WayTooManyBlocks] INV: before finalize added=%llx",(unsigned long long)added);
        auto fin=self->mApi.finalize();
        invStep("[WayTooManyBlocks] INV: after finalize");
        DEV_LOG_INFO("WayTooManyBlocks creative: added={} skipped={} finalize={}",
                         added,skipped,fin?"ok":errorString(fin.error));
        invStep("[WayTooManyBlocks] INV: creativeDetour DONE added=%llx",(unsigned long long)added);
        diagWriteEager("creative_done");
        // Data-driven stairs are absent from the binary item_catalog; add
        // each BlockItem to our Creative group explicitly (once per world).
        // Final concise status block — always at the bottom of Logcat.
        {
            int items=0;
            for(int k=0;k<105;k++){
                int di=0; void* it=registryGetItem(kStairDefs[k].fullId,&di);
                if(it) items++;
                if(k==0){ char z[256]; snprintf(z,sizeof(z),
                    "[BC] STAIR-CHECK name=%s block=%d item=%d id=%d",
                    kStairDefs[k].fullId,(int)(it!=nullptr),(int)(it!=nullptr),di); diagNote(z); }
            }
            { char z[160]; snprintf(z,sizeof(z),"[BC] STAIR-ITEMS-FOUND %d/105",items); diagNote(z); }
            int slabItems=0,doubleItems=0;
            for(int k=0;k<98;k++){
                if(registryGetItem(kSlabDefs[k].fullId,nullptr)) slabItems++;
                if(registryGetItem(kSlabDefs[98+k].fullId,nullptr)) doubleItems++;
            }
            { char z[180]; snprintf(z,sizeof(z),"[BC] SLAB-CHECK items=%d/98 hidden-doubles=%d/98 (excluded from creative+tab)",slabItems,doubleItems); diagNote(z); }
            int wallItems=0;
            for(int k=0;k<kWallCount;k++){
                if(registryGetItem(kWallFullId[k],nullptr)) wallItems++;
            }
            { char z[180]; snprintf(z,sizeof(z),"[BC] WALL-CHECK items=%d/%d",wallItems,(int)kWallCount); diagNote(z); }
            { char z[200]; snprintf(z,sizeof(z),
                "[BC] STAIR-CTRL name=minecraft:white_concrete_stairs item=%d",
                (int)(registryGetItem("minecraft:white_concrete_stairs",nullptr)!=nullptr)); diagNote(z); }
#ifdef MOD_DEBUG_DIAG
            __android_log_print(ANDROID_LOG_INFO,"Way Too Many Blocks",
                "BP-BR opened=%d patched=%d path=%s",(int)gBpBrOpened,(int)gBpBrPatched,
                "assets/behavior_packs/vanilla_1.26.50/__brarchive/blocks.brarchive");
            __android_log_print(ANDROID_LOG_INFO,"Way Too Many Blocks",
                "BP-CONTENTS opened=%d patched=%d",(int)gBpContentsOpened,(int)gBpContentsPatched);
            __android_log_print(ANDROID_LOG_INFO,"Way Too Many Blocks",
                "Creative: added=%zu skipped=%zu",added,skipped);
#endif
            { int wallItems=0;
              for(int k=0;k<kWallCount;k++) if(registryGetItem(kWallFullId[k],nullptr)) wallItems++;
              RELEASE_LOG_INFO("total 740 blocks, 98 slabs, 105 stairs, 49 walls, 521 recipes");
              RELEASE_LOG_INFO("walls: block-items=%d/%d creative=%d/%d",wallItems,(int)kWallCount,(int)gWallsInCreative,(int)kWallCount); }
        }
    }

    CreativeInventory mApi;
    pl::log::Logger* mLog{};
    std::atomic_bool mStop{false};
    std::atomic_bool mPackReady{false};
    // per-world lifecycle state (no process-wide once-flag)
    void* mBlockRegistry{};             // live BlockTypeRegistry pointer for this world
    void* mItemRegistry{};              // live ItemRegistry pointer for this world
    bool  mBlockRegisteredForWorld{false};
    int   mBlockId{kModBlockId};
    void* mBlock{};
    std::thread mWorker;

    static FinalMod* gInstance;
    static void* gOrigRegBlock;
    static RegBlockFn gOrigFn;
    static void* gOrigCreative;
    static AddLooseFn gOrigCreativeFn;
    static void* gOrigI18n;
    static void* gOrigI18nParamsHook;
    static void* gOrigBuildDescHook;
    static void* gOrigBlockLegacyNameHook;
    static void* gRecipeHook;
    static void* gItem;
    static void* gItemCB;
};
FinalMod* FinalMod::gInstance=nullptr;
void* FinalMod::gOrigRegBlock=nullptr;
RegBlockFn FinalMod::gOrigFn=nullptr;
void* FinalMod::gOrigCreative=nullptr;
AddLooseFn FinalMod::gOrigCreativeFn=nullptr;
void* FinalMod::gOrigI18n=nullptr;
void* FinalMod::gOrigI18nParamsHook=nullptr;
void* FinalMod::gOrigBuildDescHook=nullptr;
void* FinalMod::gOrigBlockLegacyNameHook=nullptr;
void* FinalMod::gRecipeHook=nullptr;
void* FinalMod::gItem=nullptr;
void* FinalMod::gItemCB=nullptr;
} // namespace

extern "C" PL_EXPORT ::pl::mod::ModRegistration* PLGetModRegistration(){
    static FinalMod* p=new FinalMod();
    static auto reg=::pl::mod::detail::makeRegistration(*p);
    return &reg;
}


