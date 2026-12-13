# ============================================================================
# implant/Makefile — DEPRECATED pour le payload Windows.
#
# L'ancienne règle `gcc … -framework ApplicationServices` (cible
# `fsociety-implant`) ne construit PAS le payload : `implant/src/main.c` est
# Windows-only (windows.h, Winsock2, WinAPI, winreg, tlhelp32, shellapi…) et
# `-framework ApplicationServices` est un flag macOS. Elle échouait sur Linux.
#
# Construction réelle du payload Windows — cross-compile MinGW-w64 depuis
# Linux, depuis la racine du dépôt :
#
#   cp .env.example .env         # une fois ; C2_HOST = IP de l'hôte
#   ./scripts/build_payload.sh   # DLL + EXE + fsociety.enc
#
# Le script lit .env et passe -DFS_C2_HOST/-DFS_C2_PORT au compilateur :
# l'adresse C2 est embarquée au build, aucune IP n'est écrite dans les
# sources, et la victime n'a rien à configurer.
#
# Ce Makefile ne produit rien et ne supprime aucun artefact committé
# (`fsociety-implant`, `implant/build/*`, `fsociety.dll/.exe/.enc`) pour ne pas
# détruire de travail. Il rend `make` racine non bloquant sur Linux.
# ============================================================================

.PHONY: all clean

all:
	@echo "implant: payload Windows — utiliser MinGW-w64 (voir README §2 ou en-tête de ce fichier)."
	@echo "implant: rien à construire ici sur cette plateforme."

clean:
	@true
