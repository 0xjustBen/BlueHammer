# BlueHammer

Windows Defender Signature Update LPE — TOCTOU arbitrary file read to SYSTEM.

Modular from-scratch reimplementation of the Nightmare-Eclipse/BlueHammer PoC.

## Status

Tested on Windows 11 25H2, it doesn't work on 22H2, 23H2, 24H2

## Build (MSVC / Visual Studio 2022)

```powershell
mkdir build && cd build
cmake .. -G "Visual Studio 17 2022" -A x64
cmake --build . --config Release
```

Output: `build/Release/BlueHammer.exe`

### offreg.lib

Needed for SAM hive parsing. Find it at:

```
C:\Program Files (x86)\Windows Kits\10\Lib\<version>\km\x64\offreg.lib
```

Note: the lib lives under `km\x64` (kernel-mode tree), not `um\x64`. The binary also loads `offreg.dll` dynamically at runtime, so you can skip linking the `.lib` if you prefer.

## Build (mingw-w64 cross-compile from macOS/Linux)

```bash
make -f Makefile.mingw
```

Output: `BlueHammer.exe` in the project root. Produces a fully static PE32+ x64 binary (~330KB). All Windows-specific libraries (`cldapi.dll`, `offreg.dll`, `samlib.dll`) are loaded dynamically at runtime — no import libs needed.

The mingw build uses a minimal `mingw/cfapi.h` stub for the Cloud Files API declarations since mingw-w64 doesn't ship `cfapi.h`.

## RPC Stubs

Pre-generated stubs are in `rpc/windefend_h.h` and `rpc/windefend_c.c`. To regenerate from the IDL (requires `midl.exe` from the Windows SDK):

```powershell
cd rpc
midl.exe /win64 /robust /error allocation /error bounds_check windefend.idl
```

## Usage

```
BlueHammer.exe [options]

Options:
  --target <file>   Target file to read (default: SAM hive)
  --dump-only       Only dump SAM hashes, don't escalate
  --help            Show help
```

## Modules

- `update.cpp` — Download Defender update from `go.microsoft.com/fwlink/?LinkID=121721`, parse PE `.rsrc`, extract cabinet in-memory via FDI callbacks
- `vss.cpp` — EICAR drop (reversed in binary to avoid self-detection), VSS snapshot monitoring via `NtQueryDirectoryObject` on `\Device\`
- `cloudfiles.cpp` — `CfRegisterSyncRoot` + `CfConnectSyncRoot` with callback that identifies Defender by PID from `CF_PROCESS_INFO` and takes a batch oplock to freeze it
- `race.cpp` — Batch oplock on `mpasbase.vdm`, junction swap to `\BaseNamedObjects\Restricted`, `NtCreateSymbolicLinkObject` → VSS SAM path, RPC trigger via `Proc42_ServerMpUpdateEngineSignature`
- `sam.cpp` — Offline SAM parsing via `OROpenHive`, boot key extraction from live SYSTEM class names + permutation, SAM key decrypt (AES rev 3 or RC4 rev 2), NT hash decrypt (AES or RC4 + DES-ECB)
- `escalate.cpp` — `NetUserSetInfo` password change, `LogonUserW` + `CheckTokenMembership` admin check, service creation as SYSTEM, `SamSetInformationUser` hash restore
- `main.cpp` — Stage orchestration with cleanup handler

## Security Notes

- Only network call: `https://go.microsoft.com/fwlink/?LinkID=121721&arch=x64` (legitimate Microsoft Defender update URL)
- Temporary service created in Stage 6 is deleted after use
- Original NT hashes are restored after escalation (leaves no credential modification)
