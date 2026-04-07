#pragma once
#include "common.h"

// Drop an EICAR test file to trigger Windows Defender scanning,
// which causes Defender to create a VSS snapshot.
BOOL DropEicar(const WCHAR* wszPath);

// Monitor \Device\ for new HarddiskVolumeShadowCopy* entries.
// Blocks until a new VSS device appears or timeout (ms) expires.
// On success, writes the full device path (e.g. \Device\HarddiskVolumeShadowCopy3)
// into wszDevicePath (must be MAX_PATH+ sized).
BOOL MonitorVSSCreation(WCHAR* wszDevicePath, DWORD dwTimeoutMs);

// Enumerate existing VSS snapshot device names into the provided array.
// Returns the count of snapshots found.
DWORD EnumerateExistingVSS(WCHAR (*pEntries)[MAX_PATH], DWORD dwMaxEntries);

// Clean up the EICAR file.
void CleanupEicar(const WCHAR* wszPath);
