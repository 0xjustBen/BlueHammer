#include "update.h"
#include <wininet.h>
#include <fdi.h>
#include <shlwapi.h>

#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "cabinet.lib")
#pragma comment(lib, "shlwapi.lib")

// ---------------------------------------------------------------------------
// FDI callback context for in-memory cabinet extraction
// ---------------------------------------------------------------------------

// Per-output-file state. Used as the "handle" returned from fdintCOPY_FILE
// so that subsequent FdiWrite/FdiClose calls land on the right buffer.
typedef struct _CAB_OUT {
    CAB_FILE* node;       // node in the output linked list
    DWORD     cbWritten;  // current write offset
} CAB_OUT;

typedef struct _CAB_MEM_CTX {
    // Input cabinet data
    PBYTE       pCabData;
    DWORD       cbCabData;
    DWORD       dwReadOffset;

    // Output linked list (head)
    CAB_FILE*   pHead;
    CAB_FILE*   pTail;
} CAB_MEM_CTX;

// FDI memory callbacks
static FNALLOC(FdiAlloc)    { return HeapAlloc(GetProcessHeap(), 0, cb); }
static FNFREE(FdiFree)      { HeapFree(GetProcessHeap(), 0, pv); }

// Global context for FDI callbacks (FDI passes file handles, not user context)
static CAB_MEM_CTX* g_pFdiCtx = NULL;

// Sentinel handle for the cabinet input stream
#define FDI_HANDLE_CAB    ((INT_PTR)0x1000)

static FNOPEN(FdiOpen)
{
    return FDI_HANDLE_CAB;
}

static FNREAD(FdiRead)
{
    if (hf == FDI_HANDLE_CAB) {
        if (!g_pFdiCtx) return -1;
        DWORD cbAvail = g_pFdiCtx->cbCabData - g_pFdiCtx->dwReadOffset;
        DWORD cbCopy = (cb < (UINT)cbAvail) ? cb : cbAvail;
        memcpy(pv, g_pFdiCtx->pCabData + g_pFdiCtx->dwReadOffset, cbCopy);
        g_pFdiCtx->dwReadOffset += cbCopy;
        return (UINT)cbCopy;
    }
    return 0;
}

static FNWRITE(FdiWrite)
{
    if (hf == FDI_HANDLE_CAB) return -1;
    CAB_OUT* out = (CAB_OUT*)hf;
    if (!out || !out->node || !out->node->pData) return -1;
    if (out->cbWritten + cb > out->node->cbData) return -1;
    memcpy(out->node->pData + out->cbWritten, pv, cb);
    out->cbWritten += cb;
    return (UINT)cb;
}

static FNCLOSE(FdiClose)
{
    if (hf == FDI_HANDLE_CAB) return 0;
    CAB_OUT* out = (CAB_OUT*)hf;
    if (out) HeapFree(GetProcessHeap(), 0, out);
    return 0;
}

static FNSEEK(FdiSeek)
{
    if (hf == FDI_HANDLE_CAB) {
        if (!g_pFdiCtx) return -1;
        switch (seektype) {
        case SEEK_SET: g_pFdiCtx->dwReadOffset = dist; break;
        case SEEK_CUR: g_pFdiCtx->dwReadOffset += dist; break;
        case SEEK_END: g_pFdiCtx->dwReadOffset = g_pFdiCtx->cbCabData + dist; break;
        }
        return g_pFdiCtx->dwReadOffset;
    }
    return 0;
}

static FNFDINOTIFY(FdiNotify)
{
    switch (fdint) {
    case fdintCOPY_FILE: {
        // Skip the installer wrapper — only the .vdm/.dll signature files matter.
        if (pfdin->psz1 && _stricmp(pfdin->psz1, "MpSigStub.exe") == 0)
            return 0;

        CAB_FILE* node = (CAB_FILE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CAB_FILE));
        if (!node) return -1;
        strncpy(node->szName, pfdin->psz1 ? pfdin->psz1 : "", MAX_PATH - 1);
        node->cbData = pfdin->cb;
        node->pData  = (PBYTE)HeapAlloc(GetProcessHeap(), 0, pfdin->cb);
        if (!node->pData) { HeapFree(GetProcessHeap(), 0, node); return -1; }

        if (!g_pFdiCtx->pHead) g_pFdiCtx->pHead = node;
        if (g_pFdiCtx->pTail)  g_pFdiCtx->pTail->next = node;
        g_pFdiCtx->pTail = node;

        CAB_OUT* out = (CAB_OUT*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CAB_OUT));
        if (!out) return -1;
        out->node = node;
        return (INT_PTR)out;
    }

    case fdintCLOSE_FILE_INFO:
        return TRUE;

    default:
        return 0;
    }
}

// ---------------------------------------------------------------------------
// PE resource parsing — find embedded cabinet in .rsrc section
// ---------------------------------------------------------------------------

BOOL ParsePEResourceCab(PBYTE pPE, DWORD cbPE, PBYTE* ppCab, DWORD* pcbCab)
{
    if (cbPE < sizeof(IMAGE_DOS_HEADER)) return FALSE;

    IMAGE_DOS_HEADER* pDos = (IMAGE_DOS_HEADER*)pPE;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) {
        LOG_ERR("Invalid DOS signature");
        return FALSE;
    }

    IMAGE_NT_HEADERS* pNt = (IMAGE_NT_HEADERS*)(pPE + pDos->e_lfanew);
    if ((PBYTE)pNt + sizeof(IMAGE_NT_HEADERS) > pPE + cbPE) return FALSE;
    if (pNt->Signature != IMAGE_NT_SIGNATURE) {
        LOG_ERR("Invalid PE signature");
        return FALSE;
    }

    // Find .rsrc section
    IMAGE_SECTION_HEADER* pSec = IMAGE_FIRST_SECTION(pNt);
    WORD nSections = pNt->FileHeader.NumberOfSections;

    for (WORD i = 0; i < nSections; i++) {
        if (memcmp(pSec[i].Name, ".rsrc", 5) == 0) {
            DWORD dwOffset = pSec[i].PointerToRawData;
            DWORD dwSize = pSec[i].SizeOfRawData;

            if (dwOffset + dwSize > cbPE) {
                LOG_ERR(".rsrc section extends beyond file");
                return FALSE;
            }

            // Scan .rsrc for cabinet signature "MSCF"
            PBYTE pRsrc = pPE + dwOffset;
            for (DWORD j = 0; j + 4 <= dwSize; j++) {
                if (memcmp(pRsrc + j, "MSCF", 4) == 0) {
                    // Validate cabinet header — size field at offset 8
                    if (j + 36 <= dwSize) {
                        DWORD cbCab = *(DWORD*)(pRsrc + j + 8);
                        if (cbCab > 0 && j + cbCab <= dwSize) {
                            *ppCab = pRsrc + j;
                            *pcbCab = cbCab;
                            LOG_OK("Found cabinet at .rsrc+0x%X, size %u bytes", j, cbCab);
                            return TRUE;
                        }
                    }
                }
            }
            LOG_ERR("No MSCF cabinet found in .rsrc section");
            return FALSE;
        }
    }

    LOG_ERR(".rsrc section not found in PE");
    return FALSE;
}

// ---------------------------------------------------------------------------
// In-memory cabinet extraction using FDI
// ---------------------------------------------------------------------------

BOOL ExtractCabinetInMemory(PBYTE pCab, DWORD cbCab, CAB_FILE** ppFiles)
{
    ERF erf = { 0 };
    CAB_MEM_CTX ctx = { 0 };

    ctx.pCabData     = pCab;
    ctx.cbCabData    = cbCab;
    ctx.dwReadOffset = 0;
    ctx.pHead = NULL;
    ctx.pTail = NULL;

    g_pFdiCtx = &ctx;

    HFDI hFdi = FDICreate(
        FdiAlloc, FdiFree,
        FdiOpen, FdiRead, FdiWrite, FdiClose, FdiSeek,
        cpuUNKNOWN, &erf
    );
    if (!hFdi) {
        LOG_ERR("FDICreate failed: %d/%d", erf.erfOper, erf.erfType);
        g_pFdiCtx = NULL;
        return FALSE;
    }

    BOOL bResult = FDICopy(hFdi, (char*)"update.cab", (char*)"", 0, FdiNotify, NULL, NULL);
    FDIDestroy(hFdi);
    g_pFdiCtx = NULL;

    if (!bResult || !ctx.pHead) {
        LOG_ERR("FDICopy failed or produced no files (op=%d type=%d)", erf.erfOper, erf.erfType);
        FreeCabFiles(ctx.pHead);
        return FALSE;
    }

    DWORD nFiles = 0, cbTotal = 0;
    for (CAB_FILE* p = ctx.pHead; p; p = p->next) { nFiles++; cbTotal += p->cbData; }
    LOG_OK("Extracted %u files (%u bytes) from cabinet", nFiles, cbTotal);
    for (CAB_FILE* p = ctx.pHead; p; p = p->next)
        LOG_INFO("  - %s (%u bytes)", p->szName, p->cbData);

    *ppFiles = ctx.pHead;
    return TRUE;
}

void FreeCabFiles(CAB_FILE* pFiles)
{
    while (pFiles) {
        CAB_FILE* next = pFiles->next;
        if (pFiles->pData) HeapFree(GetProcessHeap(), 0, pFiles->pData);
        HeapFree(GetProcessHeap(), 0, pFiles);
        pFiles = next;
    }
}

// ---------------------------------------------------------------------------
// Download Defender signature update
// ---------------------------------------------------------------------------

BOOL DownloadDefenderUpdate(CAB_FILE** ppFiles)
{
    HINTERNET hInet = NULL;
    HINTERNET hUrl = NULL;
    PBYTE pBuf = NULL;
    DWORD cbBuf = 0;
    DWORD cbAlloc = 1024 * 1024;  // Start with 1MB
    BOOL bResult = FALSE;

    printf("[*] DownloadDefenderUpdate: entering\n"); fflush(stdout);

    hInet = InternetOpenW(
        L"Windows-Update-Agent/10.0",
        INTERNET_OPEN_TYPE_PRECONFIG,
        NULL, NULL, 0
    );
    if (!hInet) {
        printf("[-] InternetOpenW failed: %lu\n", GetLastError()); fflush(stdout);
        return FALSE;
    }
    printf("[+] InternetOpenW ok\n"); fflush(stdout);

    hUrl = InternetOpenUrlW(
        hInet,
        UPDATE_URL,
        NULL, 0,
        INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE,
        0
    );
    if (!hUrl) {
        LOG_ERR("InternetOpenUrlW failed: %u", GetLastError());
        goto cleanup;
    }

    pBuf = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbAlloc);
    if (!pBuf) goto cleanup;

    // Read in chunks
    while (TRUE) {
        DWORD cbRead = 0;
        if (cbBuf + 8192 > cbAlloc) {
            cbAlloc *= 2;
            PBYTE pNew = (PBYTE)HeapReAlloc(GetProcessHeap(), 0, pBuf, cbAlloc);
            if (!pNew) goto cleanup;
            pBuf = pNew;
        }

        if (!InternetReadFile(hUrl, pBuf + cbBuf, 8192, &cbRead))
            goto cleanup;
        if (cbRead == 0) break;  // EOF
        cbBuf += cbRead;
    }

    LOG_OK("Downloaded %u bytes", cbBuf);

    // The download is a PE with an embedded cabinet in .rsrc
    // Parse PE → find cab → extract → return payload
    {
    PBYTE pCab = NULL;
    DWORD cbCab = 0;

    if (!ParsePEResourceCab(pBuf, cbBuf, &pCab, &cbCab)) {
        LOG_ERR("Failed to find cabinet in downloaded PE");
        goto cleanup;
    }

    if (!ExtractCabinetInMemory(pCab, cbCab, ppFiles)) {
        LOG_ERR("Failed to extract cabinet");
        goto cleanup;
    }

    bResult = TRUE;
    } // end scope for pCab/cbCab

cleanup:
    if (hUrl) InternetCloseHandle(hUrl);
    if (hInet) InternetCloseHandle(hInet);
    if (pBuf) HeapFree(GetProcessHeap(), 0, pBuf);
    return bResult;
}

// ---------------------------------------------------------------------------
// Stage extracted VDM files in temp directory
// ---------------------------------------------------------------------------

BOOL PrepareUpdateDirectory(CAB_FILE* pFiles, WCHAR* wszOutDir)
{
    if (!pFiles) {
        LOG_ERR("PrepareUpdateDirectory: empty file list");
        return FALSE;
    }

    WCHAR wszTemp[MAX_PATH];
    GetTempPathW(MAX_PATH, wszTemp);

    WCHAR wszGuid[40];
    GUID guid;
    CoCreateGuid(&guid);
    StringFromGUID2(guid, wszGuid, 40);

    wsprintfW(wszOutDir, L"%s\\BlueHammer_%s", wszTemp, wszGuid);
    if (!CreateDirectoryW(wszOutDir, NULL)) {
        LOG_ERR("CreateDirectoryW(%S) failed: %u", wszOutDir, GetLastError());
        return FALSE;
    }

    DWORD nWritten = 0;
    for (CAB_FILE* p = pFiles; p; p = p->next) {
        WCHAR wszName[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, p->szName, -1, wszName, MAX_PATH);

        WCHAR wszPath[MAX_PATH];
        wsprintfW(wszPath, L"%s\\%s", wszOutDir, wszName);

        HANDLE hFile = CreateFileW(
            wszPath,
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) {
            LOG_ERR("Failed to create %S: %u", wszPath, GetLastError());
            return FALSE;
        }

        DWORD cbWritten = 0;
        if (!WriteFile(hFile, p->pData, p->cbData, &cbWritten, NULL) || cbWritten != p->cbData) {
            LOG_ERR("WriteFile(%S) failed: %u", wszPath, GetLastError());
            CloseHandle(hFile);
            return FALSE;
        }
        CloseHandle(hFile);
        nWritten++;
    }

    LOG_OK("Staged %u files into: %S", nWritten, wszOutDir);
    return TRUE;
}
