// Hand-written client stub for Windows Defender RPC interface, Proc42 only.
//
// Real signature (from windefend.idl line 1342):
//   long Proc42_ServerMpUpdateEngineSignature(
//       [in] long arg_1,
//       [in, string] wchar_t* arg_2,
//       [out] error_status_t* arg_3);
//
// Wire format (NDR, going to server):
//   offset 0: long arg_1                       (4 bytes)
//   offset 4: max_count                        (4 bytes)
//   offset 8: offset (always 0)                (4 bytes)
//   offset 12: actual_count                    (4 bytes)
//   offset 16: wide-char string data           (2 * actual_count bytes)
//   pad to 4-byte alignment
//
// Wire format (coming back from server):
//   offset 0: error_status_t arg_3             (4 bytes)
//   offset 4: long return value                (4 bytes)

#include "windefend_h.h"

// ---------------------------------------------------------------------------
// Interface UUID and binding
// ---------------------------------------------------------------------------

handle_t windefend_IfHandle = NULL;

static const RPC_CLIENT_INTERFACE windefend_ClientInterface = {
    sizeof(RPC_CLIENT_INTERFACE),
    { { 0xc503f532, 0x443a, 0x4c69,
        { 0x83, 0x00, 0xcc, 0xd1, 0xfb, 0xdb, 0x38, 0x39 } },
      { 2, 0 } },
    { { 0x8A885D04, 0x1CEB, 0x11C9,
        { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
      { 2, 0 } },
    NULL,   // DispatchTable
    0,      // RpcProtseqEndpointCount
    NULL,   // RpcProtseqEndpoint
    0,      // Reserved
    NULL,   // InterpreterInfo
    0       // Flags
};

RPC_IF_HANDLE windefend_v2_0_c_ifspec = (RPC_IF_HANDLE)&windefend_ClientInterface;

// ---------------------------------------------------------------------------
// Proc42 — ServerMpUpdateEngineSignature
// ---------------------------------------------------------------------------

long Proc42_ServerMpUpdateEngineSignature(
    handle_t IDL_handle,
    long     arg_1,
    wchar_t* arg_2,
    long*    arg_3)
{
    RPC_MESSAGE RpcMsg;
    RPC_STATUS  status;
    long        retval = 0;
    DWORD       charCount;
    DWORD       cbString;
    DWORD       cbMsg;
    unsigned char* p;

    if (!arg_2 || !arg_3)
        return E_INVALIDARG;

    if (!IDL_handle)
        IDL_handle = windefend_IfHandle;

    *arg_3 = 0;

    charCount = (DWORD)(wcslen(arg_2) + 1);   // include NUL
    cbString  = charCount * sizeof(wchar_t);

    // 4 (arg_1) + 4 (max_count) + 4 (offset) + 4 (actual_count) + string
    cbMsg = 4 + 4 + 4 + 4 + cbString;
    // pad to 4-byte alignment (already 4-aligned since wchar_t = 2)
    cbMsg = (cbMsg + 3) & ~3u;

    memset(&RpcMsg, 0, sizeof(RpcMsg));
    RpcMsg.Handle                  = IDL_handle;
    RpcMsg.ProcNum                 = 42;
    RpcMsg.RpcInterfaceInformation = (void*)&windefend_ClientInterface;
    RpcMsg.BufferLength            = cbMsg;

    status = I_RpcGetBuffer(&RpcMsg);
    if (status != RPC_S_OK)
        return HRESULT_FROM_WIN32(status);

    p = (unsigned char*)RpcMsg.Buffer;

    // arg_1
    *(long*)p = arg_1;        p += 4;
    // conformant string header + data
    *(DWORD*)p = charCount;   p += 4;   // max count
    *(DWORD*)p = 0;           p += 4;   // offset
    *(DWORD*)p = charCount;   p += 4;   // actual count
    memcpy(p, arg_2, cbString);

    status = I_RpcSendReceive(&RpcMsg);
    if (status != RPC_S_OK) {
        I_RpcFreeBuffer(&RpcMsg);
        return HRESULT_FROM_WIN32(status);
    }

    // Unmarshal: error_status_t (4 bytes) + return value (4 bytes)
    p = (unsigned char*)RpcMsg.Buffer;
    if (RpcMsg.BufferLength >= 8) {
        *arg_3 = *(long*)p;
        retval = *(long*)(p + 4);
    } else if (RpcMsg.BufferLength >= 4) {
        retval = *(long*)p;
    }

    I_RpcFreeBuffer(&RpcMsg);
    return retval;
}

// ---------------------------------------------------------------------------
// Proc43 — ServerMpRollbackEngineSignature
//
// IDL: long Proc43(
//        [in] long arg_1,           // signature type (0..3)
//        [in] long arg_2,           // rollback target (in {0..5, 8..11})
//        [out] error_status_t* arg_3);
//
// Wire format (to server):
//   offset 0: long arg_1   (4 bytes)
//   offset 4: long arg_2   (4 bytes)
// Wire format (from server):
//   offset 0: error_status_t arg_3   (4 bytes)
//   offset 4: long return            (4 bytes)
// ---------------------------------------------------------------------------

long Proc43_ServerMpRollbackEngineSignature(
    handle_t IDL_handle,
    long     arg_1,
    long     arg_2,
    long*    arg_3)
{
    RPC_MESSAGE RpcMsg;
    RPC_STATUS  status;
    long        retval = 0;
    unsigned char* p;

    if (!arg_3)
        return E_INVALIDARG;

    if (!IDL_handle)
        IDL_handle = windefend_IfHandle;

    *arg_3 = 0;

    memset(&RpcMsg, 0, sizeof(RpcMsg));
    RpcMsg.Handle                  = IDL_handle;
    RpcMsg.ProcNum                 = 43;
    RpcMsg.RpcInterfaceInformation = (void*)&windefend_ClientInterface;
    RpcMsg.BufferLength            = 8;   // 2 longs

    status = I_RpcGetBuffer(&RpcMsg);
    if (status != RPC_S_OK)
        return HRESULT_FROM_WIN32(status);

    p = (unsigned char*)RpcMsg.Buffer;
    *(long*)p       = arg_1;
    *(long*)(p + 4) = arg_2;

    status = I_RpcSendReceive(&RpcMsg);
    if (status != RPC_S_OK) {
        I_RpcFreeBuffer(&RpcMsg);
        return HRESULT_FROM_WIN32(status);
    }

    p = (unsigned char*)RpcMsg.Buffer;
    if (RpcMsg.BufferLength >= 8) {
        *arg_3 = *(long*)p;
        retval = *(long*)(p + 4);
    } else if (RpcMsg.BufferLength >= 4) {
        retval = *(long*)p;
    }

    I_RpcFreeBuffer(&RpcMsg);
    return retval;
}
