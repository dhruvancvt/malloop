/* Benign: starts victim.exe and makes it run kernel32!Sleep(100) on a remote thread. No code is written. */
#include <windows.h>
#include <stdio.h>
int main(void) {
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    char cmd[] = "C:\\vmtest\\victim.exe";
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 1;
    Sleep(1000);
    HANDLE p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pi.dwProcessId);
    if (!p) return 2;
    HANDLE t = CreateRemoteThread(p, NULL, 0,
        (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(GetModuleHandleA("kernel32"), "Sleep"), (void *)100, 0, NULL);
    if (!t) return 3;
    WaitForSingleObject(t, 5000);
    Sleep(2000);
    TerminateProcess(pi.hProcess, 0);
    return 0;
}
