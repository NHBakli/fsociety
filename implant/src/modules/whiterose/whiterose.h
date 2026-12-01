#ifndef WHITEROSE_H
#define WHITEROSE_H

#include <stddef.h>

/* ==========================================================
 * whiterose — durcissement MINIMAL (furtivité), PAS un bypass AV.
 *
 * Ce module N'implémente PAS : contournement Defender, AMSI bypass,
 * unhooking ntdll, syscalls malveillants, exclusions AV, ni garantie
 * « non détecté ». Il ne désactive jamais l'antivirus.
 *
 * Fournit seulement des primitives petites et honnêtes :
 *  - wr_xor_copy   : copie déchiffrée XOR d'une chaîne ;
 *  - wr_xor_match  : comparaison XOR sans chaîne claire contiguë ;
 *  - wr_resolve    : résolution dynamique LoadLibraryA + GetProcAddress.
 *
 * Le reste du plan `whiterose` (syscalls directs, NtCreateThreadEx,
 * QueueUserAPC, unhooking, AMSI, timing, artefacts disque…) reste à
 * implémenter et à TESTER sur VM Defender ON. Aucune promesse.
 * ========================================================== */

/* XOR key typique projet : 0x42 (commandes) ; payload DLL sur disque : 0x5A. */
#define WR_XOR_KEY 0x42

void wr_xor_copy(char *out, const char *in, size_t len, unsigned char key);
int  wr_xor_match(const char *s, const char *pat, size_t len, unsigned char key);
void *wr_resolve(const char *module_name, const char *func_name);

#endif
