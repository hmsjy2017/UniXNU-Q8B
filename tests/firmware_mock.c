// Host-only test, compiled against the same Mu headers as the EFI application.
#include <assert.h>
#include "../Q8bPkg/Q8bTrust.c"

STATIC UINTN Calls;
STATIC BOOLEAN Same (CHAR16 *Left, CHAR16 *Right) {
  while (*Left && *Left == *Right) { ++Left; ++Right; }
  return *Left == *Right;
}

STATIC EFI_STATUS EFIAPI Read (CHAR16 *Name, EFI_GUID *Guid, UINT32 *Attr, UINTN *Size, VOID *Data) {
  assert (Guid == &Global && *Size == 1);
  *Attr = EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
  *(UINT8 *)Data = 0;
  switch (Calls++) {
    case 0: assert (Same (Name, L"SecureBoot")); break;
    case 1: assert (Same (Name, L"SetupMode")); *(UINT8 *)Data = 1; break;
    case 2: assert (Same (Name, L"AuditMode")); return EFI_NOT_FOUND;
    case 3: assert (Same (Name, L"DeployedMode")); return EFI_DEVICE_ERROR;
    case 8: *Size = 0; break;
    case 9: *(UINT8 *)Data = 2; break;
    case 10: *Attr |= EFI_VARIABLE_NON_VOLATILE; break;
    default: assert (0);
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI Locate (EFI_GUID *Guid, VOID *Registration, VOID **Interface) {
  assert (!Registration && !*Interface);
  switch (Calls++) {
    case 4: assert (Guid == &Scm); *Interface = (VOID *)1; return EFI_SUCCESS;
    case 5: assert (Guid == &QseeCom); return EFI_NOT_FOUND;
    case 6: assert (Guid == &Kms); return EFI_SUCCESS;
    case 7: assert (Guid == &Tcg2); return EFI_DEVICE_ERROR;
    default: assert (0); return EFI_UNSUPPORTED;
  }
}

STATIC EFI_STATUS EFIAPI Print (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *Out, CHAR16 *Text) {
  static CHAR16 *Expected[] = {L"0x60260825", L"0", L"1", L"missing", L"unknown",
                               L"present", L"absent", L"unknown", L"unknown"};
  static BOOLEAN Next;
  (VOID)Out;
  if (Next) {
    assert (Calls < sizeof Expected / sizeof *Expected && Same (Text, Expected[Calls]));
  }
  Next = Same (Text, L" = ");
  return EFI_SUCCESS;
}

int main (void) {
  EFI_RUNTIME_SERVICES Rt = {.GetVariable = Read};
  EFI_BOOT_SERVICES Bs = {.LocateProtocol = Locate};
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL Out = {.OutputString = Print};
  EFI_SYSTEM_TABLE System = {.RuntimeServices = &Rt, .BootServices = &Bs,
                             .ConOut = &Out, .FirmwareRevision = 0x60260825};
  assert (ProbeMain (NULL, NULL) == EFI_UNSUPPORTED);
  assert (ProbeMain (NULL, &System) == EFI_SUCCESS && Calls == 8);
  for (UINTN i = 0; i < 3; ++i) assert (Same (Flag (&Rt, L"test"), L"unknown"));
  assert (Same (Flag (NULL, L"test"), L"unknown"));
  Bs.LocateProtocol = NULL;
  assert (Same (Present (&Bs, &Scm), L"unknown"));
  return 0;
}
