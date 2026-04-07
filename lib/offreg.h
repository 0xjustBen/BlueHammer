// Microsoft Offline Registry Library (offreg.h)
// Dynamic loading version for mingw cross-compilation
//
// The actual offreg.dll ships with Windows (System32) on Win10+.
// We load it dynamically at runtime.

#pragma once

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

// Opaque hive/key handle
typedef HANDLE ORHKEY;
typedef ORHKEY* PORHKEY;

// Function pointer types
typedef DWORD (WINAPI *fnOROpenHive)(PCWSTR lpHivePath, PORHKEY phkResult);
typedef DWORD (WINAPI *fnORCloseHive)(ORHKEY Handle);
typedef DWORD (WINAPI *fnOROpenKey)(ORHKEY Handle, PCWSTR lpSubKey, PORHKEY phkResult);
typedef DWORD (WINAPI *fnORCloseKey)(ORHKEY Handle);
typedef DWORD (WINAPI *fnORQueryInfoKey)(
    ORHKEY Handle, PWSTR lpClass, PDWORD lpcchClass,
    PDWORD lpcSubKeys, PDWORD lpcbMaxSubKeyLen, PDWORD lpcbMaxClassLen,
    PDWORD lpcValues, PDWORD lpcbMaxValueNameLen, PDWORD lpcbMaxValueLen,
    PDWORD lpcbSecurityDescriptor, PFILETIME lpftLastWriteTime
);
typedef DWORD (WINAPI *fnOREnumKey)(
    ORHKEY Handle, DWORD dwIndex, PWSTR lpName, PDWORD lpcchName,
    PWSTR lpClass, PDWORD lpcchClass, PFILETIME lpftLastWriteTime
);
typedef DWORD (WINAPI *fnORGetValue)(
    ORHKEY Handle, PCWSTR lpSubKey, PCWSTR lpValue,
    PDWORD pdwType, PVOID pvData, PDWORD pcbData
);

// Global function pointers — initialized by LoadOffreg()
extern fnOROpenHive      g_OROpenHive;
extern fnORCloseHive     g_ORCloseHive;
extern fnOROpenKey       g_OROpenKey;
extern fnORCloseKey      g_ORCloseKey;
extern fnORQueryInfoKey  g_ORQueryInfoKey;
extern fnOREnumKey       g_OREnumKey;
extern fnORGetValue      g_ORGetValue;

BOOL LoadOffreg();

// Convenience macros
#define OROpenHive      g_OROpenHive
#define ORCloseHive     g_ORCloseHive
#define OROpenKey       g_OROpenKey
#define ORCloseKey      g_ORCloseKey
#define ORQueryInfoKey  g_ORQueryInfoKey
#define OREnumKey       g_OREnumKey
#define ORGetValue      g_ORGetValue

#ifdef __cplusplus
}
#endif
