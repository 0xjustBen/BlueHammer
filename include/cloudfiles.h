#pragma once
#include "common.h"

// Opaque handle for the Cloud Files freeze context.
typedef struct _CF_FREEZE_CTX* PCF_FREEZE_CTX;

// Register a Cloud Files sync root and connect with callback handlers.
// When Defender enumerates the sync root, the FETCH_PLACEHOLDERS callback
// identifies it by PID and takes a batch oplock to freeze it.
// Returns a context handle for cleanup.
BOOL CloudFilesFreeze(const WCHAR* wszSyncRootPath, PCF_FREEZE_CTX* ppCtx);

// Check if Defender has been frozen (oplock acquired).
BOOL IsDefenderFrozen(PCF_FREEZE_CTX pCtx);

// Wait until Defender is frozen or timeout expires.
BOOL WaitForDefenderFreeze(PCF_FREEZE_CTX pCtx, DWORD dwTimeoutMs);

// Release the oplock and clean up sync root registration.
void CloudFilesRelease(PCF_FREEZE_CTX pCtx);
