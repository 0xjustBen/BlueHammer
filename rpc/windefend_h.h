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

#ifdef __cplusplus
}
#endif
