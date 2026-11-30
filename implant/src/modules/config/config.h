#ifndef CONFIG_H
#define CONFIG_H

int config_load(char *ip_out, int *port_out);

int config_save(const char *ip, int port);

int config_remove(void);

/* Variantes "dossier" : permettent à l'implant de retrouver le C2 même quand
 * il tourne sous un autre compte (ex. svchost.exe en SYSTEM, dont %APPDATA%
 * n'est pas celui de l'utilisateur qui a déposé la configuration). */
int config_load_path(const char *dir, char *ip_out, int *port_out);

int config_save_path(const char *dir, const char *ip, int port);

#endif