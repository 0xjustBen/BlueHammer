#include "update.h"
#include <wininet.h>
#include <fdi.h>
#include <shlwapi.h>
#include <fcntl.h>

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
        node->pData  = (PBYTE)HeapAlloc(GetProcessHeap(), 0, pfdin->cb ? pfdin->cb : 1);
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

    case fdintNEXT_CABINET:
        // Cabinet is a spanning set; we only have the embedded blob so we can't
        // follow the chain.  Tell FDI to abort gracefully rather than crash.
        LOG_WARN("Cabinet spans multiple archives — cannot follow next cabinet '%s'",
            pfdin->psz1 ? pfdin->psz1 : "(null)");
        return -1;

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
// Cabinet header diagnostics — log the compression type before extraction
// ---------------------------------------------------------------------------

static void DiagnoseCAB(PBYTE pCab, DWORD cbCab)
{
    // CFHEADER layout (offsets from cab start):
    //   0  sig[4]  "MSCF"
    //   4  reserved1[4]
    //   8  cbCabinet[4]
    //  12  reserved2[4]
    //  16  coffFirstCabFolder[4]
    //  20  coffFirstCabFile[4]
    //  24  checksum[4]
    //  28  versionMinor[1]
    //  29  versionMajor[1]
    //  30  cFolders[2]
    //  32  cFiles[2]
    //  34  flags[2]
    //  36  setID[2]
    //  38  iCabinet[2]
    // if flags & 0x0004 (RESERVE_PRESENT):
    //  40  cbCFHeader[2]  42  cbCFFolder[1]  43  cbCFData[1]
    //  44  abReserve[cbCFHeader]
    // CFFOLDER (at coffFirstCabFolder):
    //   0  coffCabStart[4]   4  cCFData[2]   6  typeCompress[2]

    if (cbCab < 40) { LOG_WARN("Cabinet too small to diagnose (%u bytes)", cbCab); return; }

    WORD  flags        = *(WORD* )(pCab + 34);
    DWORD coffFolder   = *(DWORD*)(pCab + 16);
    WORD  cFolders     = *(WORD* )(pCab + 30);
    BYTE  vMin         = pCab[28];
    BYTE  vMaj         = pCab[29];

    LOG_INFO("Cabinet version %u.%u, %u folder(s), flags=0x%04X", vMaj, vMin, cFolders, flags);

    if (coffFolder + 8 > cbCab) {
        LOG_WARN("coffFirstCabFolder (0x%X) out of range", coffFolder);
        return;
    }

    WORD typeCompress = *(WORD*)(pCab + coffFolder + 6);
    int  typeBase     = typeCompress & 0x000F;
    static const char* const kTypeNames[] = { "NONE", "MSZIP", "QUANTUM", "LZX" };
    const char* typeName = (typeBase <= 3) ? kTypeNames[typeBase] : "UNKNOWN";

    LOG_INFO("CFFOLDER[0] typeCompress=0x%04X (%s, window/level=0x%X)",
        typeCompress, typeName, (typeCompress >> 8) & 0xFF);

    if (typeBase > 3)
        LOG_WARN("Compression type 0x%X not supported by FDI — file-based fallback required", typeBase);
}

// ---------------------------------------------------------------------------
// File-based FDI callbacks (fallback when in-memory extraction fails)
// ---------------------------------------------------------------------------

static WCHAR g_wszFallbackOut[MAX_PATH];

static FNOPEN(FdiFileOpen)
{
    DWORD dwAccess = (oflag & _O_WRONLY) ? GENERIC_WRITE : GENERIC_READ;
    DWORD dwCreate = (oflag & _O_WRONLY) ? CREATE_ALWAYS : OPEN_EXISTING;
    HANDLE h = CreateFileA(pszFile, dwAccess,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL, dwCreate, FILE_ATTRIBUTE_NORMAL, NULL);
    return (h == INVALID_HANDLE_VALUE) ? (INT_PTR)(-1) : (INT_PTR)h;
}

static FNREAD(FdiFileRead)
{
    DWORD cbRead = 0;
    if (!ReadFile((HANDLE)hf, pv, cb, &cbRead, NULL)) return (UINT)(-1);
    return (UINT)cbRead;
}

static FNWRITE(FdiFileWrite)
{
    DWORD cbWritten = 0;
    if (!WriteFile((HANDLE)hf, pv, cb, &cbWritten, NULL)) return (UINT)(-1);
    return (UINT)cbWritten;
}

static FNCLOSE(FdiFileClose)
{
    CloseHandle((HANDLE)hf);
    return 0;
}

static FNSEEK(FdiFileSeek)
{
    DWORD dwMethod;
    switch (seektype) {
    case SEEK_SET: dwMethod = FILE_BEGIN;   break;
    case SEEK_CUR: dwMethod = FILE_CURRENT; break;
    case SEEK_END: dwMethod = FILE_END;     break;
    default:       return -1;
    }
    return (LONG)SetFilePointer((HANDLE)hf, dist, NULL, dwMethod);
}

static FNFDINOTIFY(FdiFileNotify)
{
    switch (fdint) {
    case fdintCOPY_FILE: {
        if (pfdin->psz1 && _stricmp(pfdin->psz1, "MpSigStub.exe") == 0)
            return 0;

        WCHAR wszDst[MAX_PATH];
        wsprintfW(wszDst, L"%s\\%S", g_wszFallbackOut, pfdin->psz1 ? pfdin->psz1 : "out");

        HANDLE h = CreateFileW(wszDst, GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        return (h == INVALID_HANDLE_VALUE) ? (INT_PTR)(-1) : (INT_PTR)h;
    }
    case fdintCLOSE_FILE_INFO:
        return TRUE;
    case fdintNEXT_CABINET:
        LOG_WARN("File-based: cabinet spans — cannot follow '%s'",
            pfdin->psz1 ? pfdin->psz1 : "(null)");
        return -1;
    default:
        return 0;
    }
}

static void RemoveDirContents(const WCHAR* wszDir)
{
    WCHAR wszPat[MAX_PATH];
    wsprintfW(wszPat, L"%s\\*", wszDir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(wszPat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        WCHAR wszPath[MAX_PATH];
        wsprintfW(wszPath, L"%s\\%s", wszDir, fd.cFileName);
        DeleteFileW(wszPath);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    RemoveDirectoryW(wszDir);
}

static BOOL ExtractCabinetFileBased(PBYTE pCab, DWORD cbCab, CAB_FILE** ppFiles)
{
    BOOL bResult = FALSE;
    WCHAR wszTemp[MAX_PATH];
    WCHAR wszTempCab[MAX_PATH];
    GetTempPathW(MAX_PATH, wszTemp);

    GUID guid;
    CoCreateGuid(&guid);
    WCHAR wszGuid[40];
    StringFromGUID2(guid, wszGuid, 40);
    wsprintfW(wszTempCab, L"%scab_%s.cab", wszTemp, wszGuid);
    wsprintfW(g_wszFallbackOut, L"%sout_%s",  wszTemp, wszGuid);

    // Write cabinet to disk
    HANDLE hCab = CreateFileW(wszTempCab, GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hCab == INVALID_HANDLE_VALUE) {
        LOG_ERR("Failed to create temp cab: %u", GetLastError());
        return FALSE;
    }
    DWORD cbWritten = 0;
    WriteFile(hCab, pCab, cbCab, &cbWritten, NULL);
    CloseHandle(hCab);
    if (cbWritten != cbCab) {
        LOG_ERR("Partial cab write (%u/%u bytes)", cbWritten, cbCab);
        DeleteFileW(wszTempCab);
        return FALSE;
    }

    if (!CreateDirectoryW(g_wszFallbackOut, NULL)) {
        LOG_ERR("CreateDirectoryW(fallback out) failed: %u", GetLastError());
        DeleteFileW(wszTempCab);
        return FALSE;
    }

    // FDI with real file I/O
    ERF erf = {0};
    HFDI hFdi = FDICreate(FdiAlloc, FdiFree,
        FdiFileOpen, FdiFileRead, FdiFileWrite, FdiFileClose, FdiFileSeek,
        cpuUNKNOWN, &erf);
    if (!hFdi) {
        LOG_ERR("File-based FDICreate failed: %d/%d", erf.erfOper, erf.erfType);
        goto cleanup;
    }

    {
        // FDICopy wants ANSI path + name split at the last backslash
        char szPath[MAX_PATH], szName[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, wszTemp,    -1, szPath, MAX_PATH, NULL, NULL);
        WideCharToMultiByte(CP_ACP, 0, wszTempCab, -1, szName, MAX_PATH, NULL, NULL);
        // szName = full path; extract basename
        char* pSlash = strrchr(szName, '\\');
        const char* pBaseName = pSlash ? pSlash + 1 : szName;
        // ensure szPath ends with backslash
        size_t n = strlen(szPath);
        if (n > 0 && szPath[n-1] != '\\') { szPath[n] = '\\'; szPath[n+1] = 0; }

        bResult = FDICopy(hFdi, (char*)pBaseName, szPath, 0, FdiFileNotify, NULL, NULL);
        if (!bResult)
            LOG_ERR("File-based FDICopy failed (op=%d type=%d)", erf.erfOper, erf.erfType);
        FDIDestroy(hFdi);
    }

    if (bResult) {
        // Load extracted files into CAB_FILE linked list
        WCHAR wszPat[MAX_PATH];
        wsprintfW(wszPat, L"%s\\*", g_wszFallbackOut);
        WIN32_FIND_DATAW fd;
        HANDLE hFind = FindFirstFileW(wszPat, &fd);
        CAB_FILE* pHead = NULL, *pTail = NULL;

        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;

                WCHAR wszFile[MAX_PATH];
                wsprintfW(wszFile, L"%s\\%s", g_wszFallbackOut, fd.cFileName);

                HANDLE hFile = CreateFileW(wszFile, GENERIC_READ, FILE_SHARE_READ,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hFile == INVALID_HANDLE_VALUE) continue;

                DWORD cbFile = GetFileSize(hFile, NULL);
                CAB_FILE* node = (CAB_FILE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CAB_FILE));
                if (!node) { CloseHandle(hFile); continue; }

                WideCharToMultiByte(CP_ACP, 0, fd.cFileName, -1, node->szName, MAX_PATH, NULL, NULL);
                node->cbData = cbFile;
                node->pData  = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbFile ? cbFile : 1);
                if (node->pData) {
                    DWORD cbRead = 0;
                    ReadFile(hFile, node->pData, cbFile, &cbRead, NULL);
                    node->cbData = cbRead;
                }
                CloseHandle(hFile);

                if (!pHead) pHead = node;
                if (pTail)  pTail->next = node;
                pTail = node;
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }

        if (!pHead) {
            LOG_ERR("File-based fallback: no files loaded");
            bResult = FALSE;
        } else {
            DWORD nFiles = 0, cbTotal = 0;
            for (CAB_FILE* p = pHead; p; p = p->next) { nFiles++; cbTotal += p->cbData; }
            LOG_OK("File-based fallback: loaded %u files (%u bytes)", nFiles, cbTotal);
            *ppFiles = pHead;
        }
    }

cleanup:
    RemoveDirContents(g_wszFallbackOut);
    DeleteFileW(wszTempCab);
    return bResult;
}

// ---------------------------------------------------------------------------
// In-memory cabinet extraction using FDI
// ---------------------------------------------------------------------------

BOOL ExtractCabinetInMemory(PBYTE pCab, DWORD cbCab, CAB_FILE** ppFiles)
{
    DiagnoseCAB(pCab, cbCab);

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
        LOG_ERR("FDICopy (in-memory) failed or produced no files (op=%d type=%d)",
            erf.erfOper, erf.erfType);
        FreeCabFiles(ctx.pHead);

        // Fallback: write cabinet to disk and retry with real file I/O callbacks.
        // Handles compression types and seek patterns that confuse the in-memory path.
        LOG_INFO("Trying file-based FDI fallback...");
        return ExtractCabinetFileBased(pCab, cbCab, ppFiles);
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
