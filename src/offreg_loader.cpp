#include "common.h"
#include "../lib/offreg.h"

fnOROpenHive      g_OROpenHive      = NULL;
fnORCloseHive     g_ORCloseHive     = NULL;
fnOROpenKey       g_OROpenKey       = NULL;
fnORCloseKey      g_ORCloseKey      = NULL;
fnORQueryInfoKey  g_ORQueryInfoKey  = NULL;
fnOREnumKey       g_OREnumKey       = NULL;
fnORGetValue      g_ORGetValue      = NULL;

static HMODULE g_hOffreg = NULL;

BOOL LoadOffreg()
{
    if (g_hOffreg) return TRUE;

    g_hOffreg = LoadLibraryW(L"offreg.dll");
    if (!g_hOffreg) {
        // Try alongside the exe
        g_hOffreg = LoadLibraryW(L".\\offreg.dll");
    }
    if (!g_hOffreg) {
        LOG_ERR("Failed to load offreg.dll: %u", GetLastError());
        return FALSE;
    }

    g_OROpenHive     = (fnOROpenHive)GetProcAddress(g_hOffreg, "OROpenHive");
    g_ORCloseHive    = (fnORCloseHive)GetProcAddress(g_hOffreg, "ORCloseHive");
    g_OROpenKey      = (fnOROpenKey)GetProcAddress(g_hOffreg, "OROpenKey");
    g_ORCloseKey     = (fnORCloseKey)GetProcAddress(g_hOffreg, "ORCloseKey");
    g_ORQueryInfoKey = (fnORQueryInfoKey)GetProcAddress(g_hOffreg, "ORQueryInfoKey");
    g_OREnumKey      = (fnOREnumKey)GetProcAddress(g_hOffreg, "OREnumKey");
    g_ORGetValue     = (fnORGetValue)GetProcAddress(g_hOffreg, "ORGetValue");

    if (!g_OROpenHive || !g_ORCloseHive || !g_OROpenKey || !g_ORCloseKey ||
        !g_ORQueryInfoKey || !g_OREnumKey || !g_ORGetValue)
    {
        LOG_ERR("Failed to resolve offreg functions");
        FreeLibrary(g_hOffreg);
        g_hOffreg = NULL;
        return FALSE;
    }

    LOG_OK("offreg.dll loaded dynamically");
    return TRUE;
}
