// SPDX-License-Identifier: BSD-2-Clause-Patent
// Standalone, screen-only UEFI inventory. No kernel or key operation.
#include <Uefi.h>
#include <Guid/GlobalVariable.h>
#include <Protocol/Kms.h>
#include <Protocol/Tcg2Protocol.h>

STATIC EFI_GUID Global = EFI_GLOBAL_VARIABLE;
STATIC EFI_GUID Kms = EFI_KMS_PROTOCOL_GUID;
STATIC EFI_GUID Tcg2 = EFI_TCG2_PROTOCOL_GUID;
// Protocol identifiers from edk2-msm QcomPkg.dec and Android Boot Manager Abm.dec.
// Only test installation. Do not interpret or invoke a vendor interface.
STATIC EFI_GUID Scm = {
  0x77ed108d, 0x8524, 0x4b8b, {0x9d, 0x2e, 0x34, 0x98, 0x7a, 0xec, 0xb9, 0xc1}
};
STATIC EFI_GUID QseeCom = {
  0xa74862ce, 0x680f, 0x4fe1, {0xa3, 0x11, 0xdf, 0x41, 0xf4, 0x03, 0x03, 0x91}
};

STATIC CHAR16 *Flag (EFI_RUNTIME_SERVICES *Rt, CHAR16 *Name) {
  UINT8 Value = 0xff;
  UINTN Bytes = sizeof Value;
  UINT32 Attr = 0;
  if (!Rt || !Rt->GetVariable) return L"unknown";
  EFI_STATUS Status = Rt->GetVariable (Name, &Global, &Attr, &Bytes, &Value);
  if (Status == EFI_NOT_FOUND) return L"missing";
  if (Status != EFI_SUCCESS || Bytes != sizeof Value || Value > 1 ||
      Attr != (EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS))
    return L"unknown";
  return Value ? L"1" : L"0";
}

STATIC CHAR16 *Present (EFI_BOOT_SERVICES *Bs, EFI_GUID *Guid) {
  VOID *Interface = NULL;
  if (!Bs->LocateProtocol) return L"unknown";
  EFI_STATUS Status = Bs->LocateProtocol (Guid, NULL, &Interface);
  if (Status == EFI_NOT_FOUND) return L"absent";
  if (Status != EFI_SUCCESS || !Interface) return L"unknown";
  return L"present";
}

STATIC VOID Put (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *Out, CHAR16 *Text) {
  Out->OutputString (Out, Text);
}

STATIC VOID Row (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *Out, CHAR16 *Name, CHAR16 *Value) {
  Put (Out, Name);
  Put (Out, L" = ");
  Put (Out, Value);
  Put (Out, L"\r\n");
}

EFI_STATUS EFIAPI ProbeMain (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System) {
  (VOID)Image;
  if (!System || !System->ConOut || !System->ConOut->OutputString ||
      !System->BootServices) return EFI_UNSUPPORTED;
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *Out = System->ConOut;
  EFI_SIMPLE_TEXT_INPUT_PROTOCOL *In = System->ConIn;
  EFI_RUNTIME_SERVICES *Rt = System->RuntimeServices;
  EFI_BOOT_SERVICES *Bs = System->BootServices;
  CHAR16 Revision[] = L"0x00000000";
  for (UINTN i = 0; i < 8; ++i)
    Revision[9 - i] = L"0123456789abcdef"[(System->FirmwareRevision >> (4 * i)) & 15];
  if (Out->ClearScreen) Out->ClearScreen (Out);
  Put (Out, L"Q8B | Firmware trust probe v1 | read only\r\n\r\n");
  Row (Out, L"FirmwareRevision", Revision);
  Row (Out, L"SecureBoot", Flag (Rt, L"SecureBoot"));
  Row (Out, L"SetupMode", Flag (Rt, L"SetupMode"));
  Row (Out, L"AuditMode", Flag (Rt, L"AuditMode"));
  Row (Out, L"DeployedMode", Flag (Rt, L"DeployedMode"));
  Put (Out, L"\r\nUEFI protocols before ExitBootServices\r\n");
  Row (Out, L"SCM", Present (Bs, &Scm));
  Row (Out, L"QSEECom", Present (Bs, &QseeCom));
  Row (Out, L"KMS", Present (Bs, &Kms));
  Row (Out, L"TCG2", Present (Bs, &Tcg2));
  Put (Out, L"\r\nImage4 authorization and nonce service unverified.\r\n");
  Put (Out, L"Q8B PROBE END | Take a photo. Press a key to return.\r\n");
  if (In && In->WaitForKey && In->ReadKeyStroke && Bs->WaitForEvent) {
    UINTN Index;
    EFI_INPUT_KEY Key;
    while (Bs->WaitForEvent (1, &In->WaitForKey, &Index) == EFI_SUCCESS) {
      EFI_STATUS Status = In->ReadKeyStroke (In, &Key);
      if (Status == EFI_SUCCESS) return EFI_SUCCESS;
      if (Status != EFI_NOT_READY) break;
    }
  }
  if (Bs->Stall) Bs->Stall (60000000);
  return EFI_SUCCESS;
}
