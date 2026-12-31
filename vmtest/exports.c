/* Benign: each export appends its own name and command line to a marker file. */
#include <windows.h>
#include <stdio.h>
static void mark(const char *what, const char *args) {
    FILE *f = fopen("C:\\malloop\\out\\marker.txt", "a");
    if (f) { fprintf(f, "%s|%s\n", what, args ? args : ""); fclose(f); }
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) {
    if (why == DLL_PROCESS_ATTACH) mark("attach", "");
    return TRUE;
}
void CALLBACK StartW1(HWND w, HINSTANCE h, LPSTR cmd, int show) { mark("StartW1", cmd); }
void CALLBACK Hidden(HWND w, HINSTANCE h, LPSTR cmd, int show) { mark("Hidden", cmd); }
void CALLBACK Odd(HWND w, HINSTANCE h, LPSTR cmd, int show) { mark("Odd", cmd); }
