// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <Uefi.h>
#include <Pi/PiMultiPhase.h>
#include <Library/BaseLib.h>
#include <Library/FdtLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/MpService.h>
#include <Protocol/SimpleFileSystem.h>

typedef struct {
  UINT64 Mpidr, Midr, Isar1, Isar2, Mmfr0, Frequency, Level;
} CPU_SAMPLE;

STATIC CHAR8 Report[256 * 1024];
STATIC UINTN Used;
STATIC BOOLEAN Overflow;

STATIC VOID Append (CONST CHAR8 *Format, ...) {
  VA_LIST Args;
  if (Overflow) return;
  VA_START (Args, Format);
  Used += AsciiVSPrint (Report + Used, sizeof Report - Used, Format, Args);
  VA_END (Args);
  Overflow = (Used >= sizeof Report - 1);
}

#define READ_REG(Field, Name) __asm__ volatile ("mrs %0, " #Name : "=r" (Cpu->Field))
STATIC VOID EFIAPI Sample (VOID *Context) {
  CPU_SAMPLE *Cpu = Context;
  READ_REG (Mpidr, mpidr_el1);
  READ_REG (Midr, midr_el1);
  READ_REG (Isar1, id_aa64isar1_el1);
  READ_REG (Isar2, S3_0_C0_C6_2);
  READ_REG (Mmfr0, id_aa64mmfr0_el1);
  READ_REG (Frequency, cntfrq_el0);
  READ_REG (Level, CurrentEL);
}

STATIC VOID RecordCpu (CPU_SAMPLE *Cpu) {
  Append ("cpu %Lx %Lx %Lx %Lx %Lx %Lu %Lu\r\n", Cpu->Mpidr, Cpu->Midr,
          Cpu->Isar1, Cpu->Isar2, Cpu->Mmfr0, Cpu->Frequency, Cpu->Level >> 2);
}

STATIC VOID Cpus (VOID) {
  CPU_SAMPLE Cpu;
  EFI_MP_SERVICES_PROTOCOL *Mp;
  UINTN Total, Enabled, Bsp, Index;
  Sample (&Cpu);
  RecordCpu (&Cpu);
  Print (L"Boot CPU MIDR %Lx  EL%Lu  timer %Lu Hz\r\n", Cpu.Midr, Cpu.Level >> 2, Cpu.Frequency);
  Print (L"ISAR1 %Lx  ISAR2 %Lx  MMFR0 %Lx\r\n", Cpu.Isar1, Cpu.Isar2, Cpu.Mmfr0);
  if (EFI_ERROR (gBS->LocateProtocol (&gEfiMpServiceProtocolGuid, NULL, (VOID **)&Mp)) ||
      EFI_ERROR (Mp->GetNumberOfProcessors (Mp, &Total, &Enabled)) ||
      EFI_ERROR (Mp->WhoAmI (Mp, &Bsp))) {
    Append ("mp unavailable\r\n");
    return;
  }
  Append ("mp %u %u\r\n", (UINT32)Total, (UINT32)Enabled);
  for (Index = 0; Index < Total && Index < 8; Index++) {
    EFI_PROCESSOR_INFORMATION Info;
    if (Index == Bsp || EFI_ERROR (Mp->GetProcessorInfo (Mp, Index, &Info)) ||
        !(Info.StatusFlag & PROCESSOR_ENABLED_BIT)) continue;
    if (!EFI_ERROR (Mp->StartupThisAP (Mp, Sample, Index, NULL, 500000, &Cpu, NULL)))
      RecordCpu (&Cpu);
  }
}

STATIC EFI_STATUS Memory (VOID) {
  UINTN Bytes = 0, Key, Step, Pos;
  UINT32 Version;
  UINT8 *Map;
  EFI_STATUS Status;
  Status = gBS->GetMemoryMap (&Bytes, NULL, &Key, &Step, &Version);
  if (Status != EFI_BUFFER_TOO_SMALL) return EFI_DEVICE_ERROR;
  Bytes += 8192;
  Map = AllocatePool (Bytes);
  if (Map == NULL) return EFI_OUT_OF_RESOURCES;
  Status = gBS->GetMemoryMap (&Bytes, (VOID *)Map, &Key, &Step, &Version);
  if (!EFI_ERROR (Status) && Step >= sizeof (EFI_MEMORY_DESCRIPTOR) && Bytes % Step == 0) {
    for (Pos = 0; Pos < Bytes; Pos += Step) {
      EFI_MEMORY_DESCRIPTOR *D = (VOID *)(Map + Pos);
      Append ("mem %u %Lx %Lx %Lx\r\n", D->Type, D->PhysicalStart, D->NumberOfPages, D->Attribute);
    }
    Append ("end %u\r\n", (UINT32)(Bytes / Step));
  } else {
    Status = EFI_DEVICE_ERROR;
  }
  FreePool (Map);
  return Overflow ? EFI_BUFFER_TOO_SMALL : Status;
}

// Only create a fresh file on the volume from which this application was loaded.
STATIC EFI_STATUS Save (EFI_HANDLE Image, CHAR16 *Name) {
  EFI_LOADED_IMAGE_PROTOCOL *Loaded;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
  EFI_FILE_PROTOCOL *Root, *File;
  EFI_STATUS Status;
  UINTN Size = Used;
  Status = gBS->HandleProtocol (Image, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded);
  if (EFI_ERROR (Status)) return Status;
  Status = gBS->HandleProtocol (Loaded->DeviceHandle, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);
  if (EFI_ERROR (Status)) return Status;
  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status)) return Status;
  for (UINT32 I = 0; I < 1000; ++I) {
    UnicodeSPrint (Name, 32 * sizeof (CHAR16), L"Q8B%03u.TXT", I);
    Status = Root->Open (Root, &File, Name, EFI_FILE_MODE_READ, 0);
    if (Status == EFI_NOT_FOUND) {
      Status = Root->Open (Root, &File, Name, EFI_FILE_MODE_CREATE | EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0);
      if (!EFI_ERROR (Status)) {
        Status = File->Write (File, &Size, Report);
        if (!EFI_ERROR (Status)) Status = File->Flush (File);
        if (Size != Used) Status = EFI_DEVICE_ERROR;
        File->Close (File);
      }
      break;
    }
    if (EFI_ERROR (Status)) break;
    File->Close (File);
    Status = EFI_OUT_OF_RESOURCES;
  }
  Root->Close (Root);
  return Status;
}

EFI_STATUS EFIAPI ProbeMain (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System) {
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop;
  VOID *Loader, *Fdt;
  EFI_STATUS Status;
  CHAR16 Name[32];
  INT32 Board = -1;
  BOOLEAN HasLoader = !EFI_ERROR (gBS->LocateProtocol (&gUniXNULoaderProtocolGuid, NULL, &Loader));
  gST->ConOut->ClearScreen (gST->ConOut);
  Print (L"Q8B UniXNU probe v1  |  DarwinBoot protocol %s\r\n", HasLoader ? L"found" : L"absent");
  if (!EFI_ERROR (EfiGetSystemConfigurationTable (&gFdtTableGuid, &Fdt)) && FdtCheckHeader (Fdt) == 0) {
    INT32 Len;
    CONST CHAR8 *Ids = FdtGetProp (Fdt, 0, "compatible", &Len);
    if (Ids && Len > 0) Board = FdtStringListContains (Ids, Len, "radxa,dragon-q8b") ? 1 : 0;
  }
  Append ("Q8B-PROBE 1\r\nloader %u\r\nboard %d\r\nfirmware %x\r\n", (UINT32)HasLoader, Board, System->FirmwareRevision);
  Cpus ();
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop)) &&
      Gop->Mode && Gop->Mode->Info) {
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info = Gop->Mode->Info;
    Append ("gop %u %u %u %u %Lx %Lx\r\n", Info->HorizontalResolution, Info->VerticalResolution,
            Info->PixelsPerScanLine, Info->PixelFormat, Gop->Mode->FrameBufferBase, (UINT64)Gop->Mode->FrameBufferSize);
    Print (L"GOP %ux%u  stride %u  format %u\r\n", Info->HorizontalResolution, Info->VerticalResolution,
           Info->PixelsPerScanLine, Info->PixelFormat);
  }
  Status = Memory ();
  if (!EFI_ERROR (Status)) Status = Save (Image, Name);
  if (EFI_ERROR (Status)) Print (L"Report error %r\r\n", Status);
  else Print (L"Report saved to %s\r\n", Name);
  Print (L"Diagnostic only. Press a key to return.\r\n");
  if (gST->ConIn && gST->ConIn->WaitForKey) {
    UINTN Index;
    EFI_INPUT_KEY Key;
    if (!EFI_ERROR (gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &Index)))
      gST->ConIn->ReadKeyStroke (gST->ConIn, &Key);
  } else gBS->Stall (15000000);
  return Status;
}
