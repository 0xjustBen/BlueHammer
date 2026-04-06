# BlueHammer

Windows Defender Signature Update LPE — TOCTOU arbitrary file read to SYSTEM.

Modular from-scratch reimplementation of the Nightmare-Eclipse/BlueHammer PoC.

## Status

Tested on Windows 11 24H2 (build 26100). Results:

- **Stage 1 (download + cab extract):** working — downloads ~200MB Defender signature package, parses PE `.rsrc`, extracts ~17MB cabinet in-memory via FDI
- **Stage 2 (EICAR → VSS trigger):** limited — Defender detects and remediates the EICAR, but on build 26100 remediation does **not** create a Volume Shadow Copy. The chain stalls here on this build. Works on older Win10/11 builds where Defender's EICAR remediation path calls into VSS.
- **Stage 3 (Cloud Files oplock freeze):** untested (requires Stage 2)
- **Stage 4 (TOCTOU race + RPC):** untested (requires Stages 2–3)
- **Stage 5 (SAM dump):** working — tested against a manually-created VSS snapshot. Correctly extracts boot key from SYSTEM, decrypts the SAM key (RC4 rev 2), decrypts per-user NT hashes (AES rev 2 short format + DES-ECB), and recovers usernames from the V value.
- **Stage 6 (escalation):** untested (requires Stage 4's leaked SAM)

The core exploit logic (cabinet extraction, SAM crypto, RPC client stubs) is verified. The Stage 2 dependency on Defender's EICAR-triggered VSS is build-specific and the primary blocker for end-to-end testing on modern Windows.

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
- No data exfiltration — all output goes to stdout
- No persistence mechanisms
- Temporary service created in Stage 6 is deleted after use
- Original NT hashes are restored after escalation (leaves no credential modification)
