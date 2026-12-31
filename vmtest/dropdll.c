/* Benign: drops one harmless file when it is loaded. */
#include <windows.h>
#include <stdio.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) {
    if (why == DLL_PROCESS_ATTACH) {
        CreateDirectoryA("C:\\Users\\Public\\malloop-test", NULL);
        FILE *f = fopen("C:\\Users\\Public\\malloop-test\\from-dll.bat", "w");
        if (f) { fputs("rem harmless\n", f); fclose(f); }
    }
    return TRUE;
}
__declspec(dllexport) void CALLBACK StartW1(HWND w, HINSTANCE h, LPSTR cmd, int show) {}
