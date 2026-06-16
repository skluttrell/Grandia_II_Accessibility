#include <windows.h>

static HMODULE s_real = nullptr;

void proxy_init() {
    char path[MAX_PATH];
    GetSystemDirectoryA(path, sizeof(path));
    strcat_s(path, sizeof(path), "\\dxgi.dll");
    s_real = LoadLibraryA(path);
}

// Bind all function pointers from the real dxgi.dll.
// Called once from DllMain before any forwarded call can arrive.
#define DECL(name) static void* p_##name = nullptr
#define BIND(name) p_##name = (void*)GetProcAddress(s_real, #name)

DECL(ApplyCompatResolutionQuirking);
DECL(CompatString);
DECL(CompatValue);
DECL(CreateDXGIFactory);
DECL(CreateDXGIFactory1);
DECL(CreateDXGIFactory2);
DECL(D3DKMTCheckExclusiveOwnership);
DECL(D3DKMTCheckMultiPlaneOverlaySupport);
DECL(D3DKMTCheckOcclusion);
DECL(D3DKMTCheckSharedResourceAccess);
DECL(D3DKMTCheckVidPnExclusiveOwnership);
DECL(D3DKMTCloseAdapter);
DECL(D3DKMTCreateAllocation);
DECL(D3DKMTCreateContext);
DECL(D3DKMTCreateDevice);
DECL(D3DKMTCreateSynchronizationObject);
DECL(D3DKMTDestroyAllocation);
DECL(D3DKMTDestroyContext);
DECL(D3DKMTDestroyDevice);
DECL(D3DKMTDestroySynchronizationObject);
DECL(D3DKMTEscape);
DECL(D3DKMTGetContextSchedulingPriority);
DECL(D3DKMTGetDeviceState);
DECL(D3DKMTGetDisplayModeList);
DECL(D3DKMTGetMultisampleMethodList);
DECL(D3DKMTGetRuntimeData);
DECL(D3DKMTGetSharedResourceAdapterLuid);
DECL(D3DKMTLock);
DECL(D3DKMTOpenAdapterFromHdc);
DECL(D3DKMTOpenAdapterFromLuid);
DECL(D3DKMTOpenResource);
DECL(D3DKMTOpenSharedResource);
DECL(D3DKMTOpenSharedResourceNtHandle);
DECL(D3DKMTOpenSynchronizationObject);
DECL(D3DKMTPresent);
DECL(D3DKMTQueryAdapterInfo);
DECL(D3DKMTQueryAllocationResidency);
DECL(D3DKMTQueryResourceInfo);
DECL(D3DKMTQueryStatistics);
DECL(D3DKMTRender);
DECL(D3DKMTSetAllocationPriority);
DECL(D3DKMTSetContextSchedulingPriority);
DECL(D3DKMTSetDisplayMode);
DECL(D3DKMTSetDisplayPrivateDriverFormat);
DECL(D3DKMTSetGammaRamp);
DECL(D3DKMTSetVidPnSourceOwner);
DECL(D3DKMTSignalSynchronizationObject);
DECL(D3DKMTUnlock);
DECL(D3DKMTWaitForSynchronizationObject);
DECL(DXGIDumpJournal);
DECL(DXGIGetDebugInterface1);
DECL(DXGIReportAdapterConfiguration);
DECL(PIXBeginCapture);
DECL(PIXEndCapture);
DECL(PIXGetCaptureState);
DECL(SetAppCompatStringPointer);
DECL(UpdateHMDEmulationStatus);

#undef DECL

void proxy_resolve_all() {
    BIND(ApplyCompatResolutionQuirking);
    BIND(CompatString);
    BIND(CompatValue);
    BIND(CreateDXGIFactory);
    BIND(CreateDXGIFactory1);
    BIND(CreateDXGIFactory2);
    BIND(D3DKMTCheckExclusiveOwnership);
    BIND(D3DKMTCheckMultiPlaneOverlaySupport);
    BIND(D3DKMTCheckOcclusion);
    BIND(D3DKMTCheckSharedResourceAccess);
    BIND(D3DKMTCheckVidPnExclusiveOwnership);
    BIND(D3DKMTCloseAdapter);
    BIND(D3DKMTCreateAllocation);
    BIND(D3DKMTCreateContext);
    BIND(D3DKMTCreateDevice);
    BIND(D3DKMTCreateSynchronizationObject);
    BIND(D3DKMTDestroyAllocation);
    BIND(D3DKMTDestroyContext);
    BIND(D3DKMTDestroyDevice);
    BIND(D3DKMTDestroySynchronizationObject);
    BIND(D3DKMTEscape);
    BIND(D3DKMTGetContextSchedulingPriority);
    BIND(D3DKMTGetDeviceState);
    BIND(D3DKMTGetDisplayModeList);
    BIND(D3DKMTGetMultisampleMethodList);
    BIND(D3DKMTGetRuntimeData);
    BIND(D3DKMTGetSharedResourceAdapterLuid);
    BIND(D3DKMTLock);
    BIND(D3DKMTOpenAdapterFromHdc);
    BIND(D3DKMTOpenAdapterFromLuid);
    BIND(D3DKMTOpenResource);
    BIND(D3DKMTOpenSharedResource);
    BIND(D3DKMTOpenSharedResourceNtHandle);
    BIND(D3DKMTOpenSynchronizationObject);
    BIND(D3DKMTPresent);
    BIND(D3DKMTQueryAdapterInfo);
    BIND(D3DKMTQueryAllocationResidency);
    BIND(D3DKMTQueryResourceInfo);
    BIND(D3DKMTQueryStatistics);
    BIND(D3DKMTRender);
    BIND(D3DKMTSetAllocationPriority);
    BIND(D3DKMTSetContextSchedulingPriority);
    BIND(D3DKMTSetDisplayMode);
    BIND(D3DKMTSetDisplayPrivateDriverFormat);
    BIND(D3DKMTSetGammaRamp);
    BIND(D3DKMTSetVidPnSourceOwner);
    BIND(D3DKMTSignalSynchronizationObject);
    BIND(D3DKMTUnlock);
    BIND(D3DKMTWaitForSynchronizationObject);
    BIND(DXGIDumpJournal);
    BIND(DXGIGetDebugInterface1);
    BIND(DXGIReportAdapterConfiguration);
    BIND(PIXBeginCapture);
    BIND(PIXEndCapture);
    BIND(PIXGetCaptureState);
    BIND(SetAppCompatStringPointer);
    BIND(UpdateHMDEmulationStatus);
}

#undef BIND

// Naked JMP stubs — signature is irrelevant; stack is untouched.
// __declspec(naked) + inline asm is x86-only (which matches the game).
#define FORWARD(name) \
    extern "C" __declspec(naked) void name() { \
        __asm { jmp dword ptr [p_##name] } \
    }

FORWARD(ApplyCompatResolutionQuirking)
FORWARD(CompatString)
FORWARD(CompatValue)
FORWARD(CreateDXGIFactory)
FORWARD(CreateDXGIFactory1)
FORWARD(CreateDXGIFactory2)
FORWARD(D3DKMTCheckExclusiveOwnership)
FORWARD(D3DKMTCheckMultiPlaneOverlaySupport)
FORWARD(D3DKMTCheckOcclusion)
FORWARD(D3DKMTCheckSharedResourceAccess)
FORWARD(D3DKMTCheckVidPnExclusiveOwnership)
FORWARD(D3DKMTCloseAdapter)
FORWARD(D3DKMTCreateAllocation)
FORWARD(D3DKMTCreateContext)
FORWARD(D3DKMTCreateDevice)
FORWARD(D3DKMTCreateSynchronizationObject)
FORWARD(D3DKMTDestroyAllocation)
FORWARD(D3DKMTDestroyContext)
FORWARD(D3DKMTDestroyDevice)
FORWARD(D3DKMTDestroySynchronizationObject)
FORWARD(D3DKMTEscape)
FORWARD(D3DKMTGetContextSchedulingPriority)
FORWARD(D3DKMTGetDeviceState)
FORWARD(D3DKMTGetDisplayModeList)
FORWARD(D3DKMTGetMultisampleMethodList)
FORWARD(D3DKMTGetRuntimeData)
FORWARD(D3DKMTGetSharedResourceAdapterLuid)
FORWARD(D3DKMTLock)
FORWARD(D3DKMTOpenAdapterFromHdc)
FORWARD(D3DKMTOpenAdapterFromLuid)
FORWARD(D3DKMTOpenResource)
FORWARD(D3DKMTOpenSharedResource)
FORWARD(D3DKMTOpenSharedResourceNtHandle)
FORWARD(D3DKMTOpenSynchronizationObject)
FORWARD(D3DKMTPresent)
FORWARD(D3DKMTQueryAdapterInfo)
FORWARD(D3DKMTQueryAllocationResidency)
FORWARD(D3DKMTQueryResourceInfo)
FORWARD(D3DKMTQueryStatistics)
FORWARD(D3DKMTRender)
FORWARD(D3DKMTSetAllocationPriority)
FORWARD(D3DKMTSetContextSchedulingPriority)
FORWARD(D3DKMTSetDisplayMode)
FORWARD(D3DKMTSetDisplayPrivateDriverFormat)
FORWARD(D3DKMTSetGammaRamp)
FORWARD(D3DKMTSetVidPnSourceOwner)
FORWARD(D3DKMTSignalSynchronizationObject)
FORWARD(D3DKMTUnlock)
FORWARD(D3DKMTWaitForSynchronizationObject)
FORWARD(DXGIDumpJournal)
FORWARD(DXGIGetDebugInterface1)
FORWARD(DXGIReportAdapterConfiguration)
FORWARD(PIXBeginCapture)
FORWARD(PIXEndCapture)
FORWARD(PIXGetCaptureState)
FORWARD(SetAppCompatStringPointer)
FORWARD(UpdateHMDEmulationStatus)

#undef FORWARD
