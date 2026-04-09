#include "common.h"

NtApis g_Nt = { 0 };

BOOL InitNtApis()
{
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        LOG_ERR("Failed to get ntdll handle");
        return FALSE;
    }

#define RESOLVE(name) \
    g_Nt.name = (fn##name)GetProcAddress(hNtdll, #name); \
    if (!g_Nt.name) { LOG_ERR("Failed to resolve %s", #name); return FALSE; }

    RESOLVE(NtOpenDirectoryObject);
    RESOLVE(NtQueryDirectoryObject);
    RESOLVE(NtCreateSymbolicLinkObject);
    RESOLVE(NtOpenSymbolicLinkObject);
    RESOLVE(NtCreateDirectoryObjectEx);
    RESOLVE(NtClose);
    RESOLVE(RtlDosPathNameToNtPathName_U);
    RESOLVE(RtlInitUnicodeString);

#undef RESOLVE

    LOG_OK("NT APIs resolved");
    return TRUE;
}
