#ifndef KEYLOG_H
#define KEYLOG_H

// buffer global où les touches capturées sont stockées
extern char keylog_buffer[4096];

char *start_keylog(int duration_seconds);

#endif