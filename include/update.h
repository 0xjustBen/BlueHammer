#pragma once
#include "common.h"

// Download the latest Defender signature update package.
// Returns a heap-allocated buffer containing the extracted VDM files.
// Sets *pcbOut to the total size. Caller must free with HeapFree.
BOOL DownloadDefenderUpdate(PBYTE* ppPayload, DWORD* pcbOut);

// Parse PE .rsrc section to locate embedded cabinet data.
// pPE points to the mapped PE, cbPE is its size.
// On success, *ppCab and *pcbCab point into pPE at the cabinet offset.
BOOL ParsePEResourceCab(PBYTE pPE, DWORD cbPE, PBYTE* ppCab, DWORD* pcbCab);

// Extract cabinet in-memory using FDI API.
// Returns heap buffer with extracted content.
BOOL ExtractCabinetInMemory(PBYTE pCab, DWORD cbCab, PBYTE* ppOut, DWORD* pcbOut);

// Stage extracted VDM files into a temp directory for the TOCTOU attack.
// Returns the directory path in wszOutDir (must be MAX_PATH+ sized).
BOOL PrepareUpdateDirectory(PBYTE pPayload, DWORD cbPayload, WCHAR* wszOutDir);
