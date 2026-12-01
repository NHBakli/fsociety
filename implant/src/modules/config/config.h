#ifndef CONFIG_H
#define CONFIG_H

#include <stddef.h>

int config_load(char *ip_out, int *port_out);

int config_save(const char *ip, int port);

int config_remove(void);

/* Variantes "dossier" : permettent à l'implant de retrouver le C2 même quand
 * il tourne sous un autre compte (ex. svchost.exe en SYSTEM, dont %APPDATA%
 * n'est pas celui de l'utilisateur qui a déposé la configuration). */
int config_load_path(const char *dir, char *ip_out, int *port_out);

int config_save_path(const char *dir, const char *ip, int port);

/* Charge la configuration C2 dans cet ordre, sans aucune adresse codée en dur :
 *   1. <dir>\.env                 (C2_HOST=... / C2_PORT=...)
 *   2. <dir>\config.dat           (ancien format : "<ip> <port>")
 *   3. %APPDATA%\Microsoft\.env
 *   4. %APPDATA%\Microsoft\config.dat
 * Retourne 0 si une adresse a été trouvée, -1 sinon. */
int config_load_any(const char *dir, char *ip_out, size_t ip_len, int *port_out);

/* Lecture d'un fichier .env (C2_HOST / C2_PORT). Exposé pour les tests. */
int config_load_env(const char *dir, char *ip_out, size_t ip_len, int *port_out);

#endif
