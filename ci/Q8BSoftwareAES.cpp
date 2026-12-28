// SPDX-License-Identifier: BSD-2-Clause-Patent
// Late initialization on Q8B, after IOKitBSDInit publishes the IOBSD resource.
#include "OriginalAESABI.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/OSKextLib.h>
#include <kern/thread.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void construct_provider() __asm__("__GLOBAL__sub_I_NativeAES.cpp");
extern "C" {
volatile int q8b_aes_state = 0;
volatile OSReturn q8b_aes_family_result = 0;
extern volatile uint32_t native_aes_kat_status, native_aes_registered;
void q8b_start_software_aes(void);
}

static const OSMetaClass *lookup(const char *name)
{
    const OSSymbol *symbol = OSSymbol::withCString(name);
    if (!symbol) return nullptr;
    const OSMetaClass *meta = OSMetaClass::getMetaClassWithName(symbol);
    symbol->release();
    return meta;
}

static int install_provider()
{
    IOService *resources = IOService::getResourceService();
    if (!resources || !resources->getProperty("IOBSD")) return -2;
    q8b_aes_state = 2;
    // Only request a load when the prelinked family hasn't initialized yet.
    if (!lookup("IOAESAccelerator")) {
        q8b_aes_family_result = OSKextLoadKextWithIdentifier("com.apple.iokit.IOCryptoAcceleratorFamily");
        if (q8b_aes_family_result != kOSReturnSuccess) return -3;
    }
    const OSMetaClass *aes = lookup("IOAESAccelerator");
    const OSMetaClass *crypto = lookup("IOCryptoAccelerator");
    if (!aes || !crypto || aes != &IOAESAccelerator::gMetaClass || aes->getSuperClass() != crypto ||
        crypto->getSuperClass() != IOService::metaClass || crypto->getClassSize() != 0x88 ||
        aes->getClassSize() != 0x120 || lookup("NativeAES")) return -4;

    q8b_aes_state = 3;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return -5;
    construct_provider();
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) return -6;
    const OSMetaClass *provider = lookup("NativeAES");
    if (!provider || provider->getSuperClass() != aes) return -7;
    q8b_aes_state = 4;
    OSObject *object = OSMetaClass::allocClassWithName("NativeAES");
    IOService *service = OSDynamicCast(IOService, object);
    if (!service || !service->init() || !service->attach(resources)) {
        OSSafeReleaseNULL(object);
        return -8;
    }
    q8b_aes_state = 5;
    const bool started = service->start(resources);
    if (!started) service->detach(resources);
    service->release();
    if (!started) return -9;
    return native_aes_kat_status == 1 && native_aes_registered == 1 ? 6 : -10;
}

static void run_provider(void *, wait_result_t)
{
    q8b_aes_state = install_provider();
    IOLog("Q8B SoftwareAES state=%d KAT=%u registered=%u\n",
          q8b_aes_state, native_aes_kat_status, native_aes_registered);
    thread_terminate(current_thread());
}

extern "C" void q8b_start_software_aes(void)
{
    thread_t worker = nullptr;
    q8b_aes_state = 1;
    if (kernel_thread_start(run_provider, nullptr, &worker) == KERN_SUCCESS) {
        thread_deallocate(worker);
    } else {
        q8b_aes_state = -1;
    }
}
