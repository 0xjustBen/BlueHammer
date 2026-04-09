// Hand-written client header for the Windows Defender RPC interface
// (uuid c503f532-443a-4c69-8300-ccd1fbdb3839 v2.0). Only Proc42 is exposed.
#pragma once

#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>

#ifdef __cplusplus
extern "C" {
#endif

// Client binding handle — set by RpcBindingFromStringBindingW in race.cpp
extern handle_t windefend_IfHandle;

// Client interface spec for binding
extern RPC_IF_HANDLE windefend_v2_0_c_ifspec;

// Proc42 — ServerMpUpdateEngineSignature
//   arg_1 (in long):     update flags / type — pass 0
//   arg_2 (in wchar_t*): path to staged update directory
//   arg_3 (out long*):   server-returned error_status_t
// Returns: long (HRESULT)
long Proc42_ServerMpUpdateEngineSignature(
    handle_t IDL_handle,
    long     arg_1,
    wchar_t* arg_2,
    long*    arg_3);

// Proc43 — ServerMpRollbackEngineSignature
//   arg_1 (in long):  signature type — 0=AntiVirus, 1=AntiSpyware, 2=NIS, 3=Other
//   arg_2 (in long):  rollback target — must be in {0..5, 8..11}
//   arg_3 (out long*): server-returned error_status_t
// Returns: long (HRESULT)
long Proc43_ServerMpRollbackEngineSignature(
    handle_t IDL_handle,
    long     arg_1,
    long     arg_2,
    long*    arg_3);

#ifdef __cplusplus
}
#endif
