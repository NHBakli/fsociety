CC     = gcc
CFLAGS = -std=c17 -Wall -Wextra -Werror -pedantic \
         -Wshadow -Wconversion -Wsign-conversion -Wformat=2 -Wundef \
         -Wstrict-prototypes -Wvla -Wcast-qual -Wpointer-arith -Wwrite-strings \
         -O2 -Iinclude -I../common/include
SRCS = src/main.c src/utils.c src/session.c src/server.c src/controller.c src/logger.c \
       ../common/src/xor.c ../common/src/http.c ../common/src/env.c
TARGET = fsociety-server

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) -pthread

clean:
	rm -f $(TARGET)
