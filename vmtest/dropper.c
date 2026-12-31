/* Benign stand-in for a packed dropper. Drops harmless files, and keeps a PE and a decoded string in memory only.
   The in-memory PE is laid out as a loader would, but is never executed (the pages are not even executable). */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#define DIR "C:\\Users\\Public\\malloop-test\\"
static void drop(const char *path, const void *data, DWORD n) {
    FILE *f = fopen(path, "wb");
    if (f) { fwrite(data, 1, n, f); fclose(f); }
}
int main(void) {
    static unsigned char file[1 << 20];
    FILE *f = fopen("C:\\vmtest\\exports.dll", "rb");
    if (!f) return 1;
    DWORD n = (DWORD)fread(file, 1, sizeof file, f);
    fclose(f);
    CreateDirectoryA(DIR, NULL);
    drop(DIR "stage2.dll", file, n);
    drop(DIR "notes.txt", "harmless note", 13);
    drop(DIR "deleted.tmp", "gone", 4);
    DeleteFileA(DIR "deleted.tmp");
    system("cmd /c echo rem harmless> " DIR "child.bat");

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(file + ((IMAGE_DOS_HEADER *)file)->e_lfanew);
    unsigned char *m = VirtualAlloc(NULL, nt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m) return 2;
    memcpy(m, file, nt->OptionalHeader.SizeOfHeaders);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++)
        memcpy(m + s[i].VirtualAddress, file + s[i].PointerToRawData, s[i].SizeOfRawData);
    SecureZeroMemory(file, sizeof file);

    char *secret = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    static const char enc[] = "nbmmppq.pomz.jo.nfnpsz"; /* each letter shifted by one */
    for (int i = 0; enc[i]; i++) secret[i] = enc[i] - 1;
    Sleep(90000);
    return m[0] + secret[0] == 0;
}
