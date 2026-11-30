# ============================================================================
# implant/Makefile — DEPRECATED pour le payload Windows.
#
# L'ancienne règle `gcc … -framework ApplicationServices` (cible
# `fsociety-implant`) ne construit PAS le payload : `implant/src/main.c` est
# Windows-only (windows.h, Winsock2, WinAPI, winreg, tlhelp32, shellapi…) et
# `-framework ApplicationServices` est un flag macOS. Elle échouait sur Linux.
#
# Construction réelle du payload Windows — cross-compile MinGW-w64 depuis
# Linux, voir README §2. Commande canonique (depuis la racine du dépôt) :
#
#   x86_64-w64-mingw32-gcc -m64 -shared -DBUILD_DLL -o fsociety.dll \
#     implant/src/main.c \
#     implant/src/modules/keylog/keylog.c \
#     implant/src/modules/fivenine/fivenine.c \
#     implant/src/modules/config/config.c \
#     implant/src/modules/injection/injection.c \
#     implant/src/modules/whiterose/whiterose.c \
#     -Iimplant/include -Iimplant/src \
#     -Iimplant/src/modules/fivenine -Iimplant/src/modules/keylog \
#     -Iimplant/src/modules/config -Iimplant/src/modules/injection \
#     -Iimplant/src/modules/whiterose \
#     -lws2_32 -ladvapi32 -luser32 -lshell32 -lntdll
#   python3 encrypt.py            # fsociety.dll -> fsociety.enc (XOR 0x5A)
#
# (sans -DBUILD_DLL pour le loader `fsociety.exe`, avec `-mwindows`.)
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
