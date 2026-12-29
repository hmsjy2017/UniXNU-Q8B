// Q8B QEMU-only NativeRamBlock bindings to original 26C5035r mac17j IOStorageFamily symbols.
// Function symbols are movz/movk+br trampolines; data symbols are absolute .set addresses.
.text
.globl __ZN20IOBlockStorageDevice10gMetaClassE
.set __ZN20IOBlockStorageDevice10gMetaClassE, 0xfffffff00cc75220
.globl __ZN20IOBlockStorageDevice10superClassE
.set __ZN20IOBlockStorageDevice10superClassE, 0xfffffff00891cb68
.globl __ZN20IOBlockStorageDevice11requestIdleEv
__ZN20IOBlockStorageDevice11requestIdleEv:
 bti c
 movz x16, #0x60a4, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice13doSetPriorityEP26IOBlockStorageDeviceExtentjh
__ZN20IOBlockStorageDevice13doSetPriorityEP26IOBlockStorageDeviceExtentjh:
 bti c
 movz x16, #0x6178, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice13doSynchronizeEyyj
__ZN20IOBlockStorageDevice13doSynchronizeEyyj:
 bti c
 movz x16, #0x6198, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice13setPropertiesEP8OSObject
__ZN20IOBlockStorageDevice13setPropertiesEP8OSObject:
 bti c
 movz x16, #0x5f04, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice17doLockUnlockMediaEb
__ZN20IOBlockStorageDevice17doLockUnlockMediaEb:
 bti c
 movz x16, #0x6074, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice17reportLockabilityEPb
__ZN20IOBlockStorageDevice17reportLockabilityEPb:
 bti c
 movz x16, #0x6084, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice18doSynchronizeCacheEv
__ZN20IOBlockStorageDevice18doSynchronizeCacheEv:
 bti c
 movz x16, #0x6188, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice18getWriteCacheStateEPb
__ZN20IOBlockStorageDevice18getWriteCacheStateEPb:
 bti c
 movz x16, #0x6054, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice18setWriteCacheStateEb
__ZN20IOBlockStorageDevice18setWriteCacheStateEb:
 bti c
 movz x16, #0x6064, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice20doGetProvisionStatusEyyPjP35IOBlockStorageProvisionDeviceExtenty
__ZN20IOBlockStorageDevice20doGetProvisionStatusEyyPjP35IOBlockStorageProvisionDeviceExtenty:
 bti c
 movz x16, #0x61cc, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice22reportPollRequirementsEPbS0_
__ZN20IOBlockStorageDevice22reportPollRequirementsEPbS0_:
 bti c
 movz x16, #0x6094, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice4Ev
__ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice4Ev:
 bti c
 movz x16, #0x61dc, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice5Ev
__ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice5Ev:
 bti c
 movz x16, #0x61f0, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice6Ev
__ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice6Ev:
 bti c
 movz x16, #0x6204, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice7Ev
__ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice7Ev:
 bti c
 movz x16, #0x6218, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice8Ev
__ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice8Ev:
 bti c
 movz x16, #0x622c, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice9Ev
__ZN20IOBlockStorageDevice30_RESERVEDIOBlockStorageDevice9Ev:
 bti c
 movz x16, #0x6240, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice10Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice10Ev:
 bti c
 movz x16, #0x6254, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice11Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice11Ev:
 bti c
 movz x16, #0x6268, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice12Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice12Ev:
 bti c
 movz x16, #0x627c, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice13Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice13Ev:
 bti c
 movz x16, #0x6290, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice14Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice14Ev:
 bti c
 movz x16, #0x62a4, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice15Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice15Ev:
 bti c
 movz x16, #0x62b8, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice16Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice16Ev:
 bti c
 movz x16, #0x62cc, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice17Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice17Ev:
 bti c
 movz x16, #0x62e0, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice18Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice18Ev:
 bti c
 movz x16, #0x62f4, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice19Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice19Ev:
 bti c
 movz x16, #0x6308, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice20Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice20Ev:
 bti c
 movz x16, #0x631c, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice21Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice21Ev:
 bti c
 movz x16, #0x6330, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice22Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice22Ev:
 bti c
 movz x16, #0x6344, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice23Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice23Ev:
 bti c
 movz x16, #0x6358, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice24Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice24Ev:
 bti c
 movz x16, #0x636c, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice25Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice25Ev:
 bti c
 movz x16, #0x6380, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice26Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice26Ev:
 bti c
 movz x16, #0x6394, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice27Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice27Ev:
 bti c
 movz x16, #0x63a8, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice28Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice28Ev:
 bti c
 movz x16, #0x63bc, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice29Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice29Ev:
 bti c
 movz x16, #0x63d0, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice30Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice30Ev:
 bti c
 movz x16, #0x63e4, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice31Ev
__ZN20IOBlockStorageDevice31_RESERVEDIOBlockStorageDevice31Ev:
 bti c
 movz x16, #0x63f8, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice4initEP12OSDictionary
__ZN20IOBlockStorageDevice4initEP12OSDictionary:
 bti c
 movz x16, #0x5d60, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice7doUnmapEP26IOBlockStorageDeviceExtentjj
__ZN20IOBlockStorageDevice7doUnmapEP26IOBlockStorageDeviceExtentjj:
 bti c
 movz x16, #0x60c4, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice9MetaClassC1Ev
__ZN20IOBlockStorageDevice9MetaClassC1Ev:
 bti c
 movz x16, #0x5c38, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice9MetaClassC2Ev
__ZN20IOBlockStorageDevice9MetaClassC2Ev:
 bti c
 movz x16, #0x5cdc, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice9MetaClassD0Ev
__ZN20IOBlockStorageDevice9MetaClassD0Ev:
 bti c
 movz x16, #0x640c, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice9MetaClassD1Ev
__ZN20IOBlockStorageDevice9MetaClassD1Ev:
 bti c
 movz x16, #0x5c84, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice9doDiscardEyy
__ZN20IOBlockStorageDevice9doDiscardEyy:
 bti c
 movz x16, #0x60b4, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevice9metaClassE
.set __ZN20IOBlockStorageDevice9metaClassE, 0xfffffff00891cb60
.globl __ZN20IOBlockStorageDeviceC2EPK11OSMetaClass
__ZN20IOBlockStorageDeviceC2EPK11OSMetaClass:
 bti c
 movz x16, #0x5c8c, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDeviceD0Ev
__ZN20IOBlockStorageDeviceD0Ev:
 bti c
 movz x16, #0x4d8, lsl #0
 movk x16, #0xaed, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDeviceD1Ev
__ZN20IOBlockStorageDeviceD1Ev:
 bti c
 movz x16, #0x4d0, lsl #0
 movk x16, #0xaed, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDeviceD2Ev
__ZN20IOBlockStorageDeviceD2Ev:
 bti c
 movz x16, #0x5cc4, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevicedlEPvm
__ZN20IOBlockStorageDevicedlEPvm:
 bti c
 movz x16, #0x5d48, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZN20IOBlockStorageDevicenwEm
__ZN20IOBlockStorageDevicenwEm:
 bti c
 movz x16, #0x5d34, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZNK20IOBlockStorageDevice11getPropertyEPK8OSSymbol
__ZNK20IOBlockStorageDevice11getPropertyEPK8OSSymbol:
 bti c
 movz x16, #0x5e00, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZNK20IOBlockStorageDevice12getMetaClassEv
__ZNK20IOBlockStorageDevice12getMetaClassEv:
 bti c
 movz x16, #0x5ccc, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZNK20IOBlockStorageDevice9MetaClass5allocEv
__ZNK20IOBlockStorageDevice9MetaClass5allocEv:
 bti c
 movz x16, #0x5d28, lsl #0
 movk x16, #0xaeb, lsl #16
 movk x16, #0xfff0, lsl #32
 movk x16, #0xffff, lsl #48
 br x16
.globl __ZTV20IOBlockStorageDevice
.set __ZTV20IOBlockStorageDevice, 0xfffffff00891cb70
.globl __ZTVN20IOBlockStorageDevice9MetaClassE
.set __ZTVN20IOBlockStorageDevice9MetaClassE, 0xfffffff00891d5b8
