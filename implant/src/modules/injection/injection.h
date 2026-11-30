#ifndef INJECTION_H
#define INJECTION_H

/* Injecte une DLL dans un processus cible (ex: "explorer.exe") via
 * VirtualAllocEx + WriteProcessMemory + CreateRemoteThread(LoadLibraryA).
 * `dll_path` : chemin de la DLL à charger. Retourne 0 si succès, -1 si échec. */
int inject_into_process(const char *target_process, const char *dll_path);

#endif