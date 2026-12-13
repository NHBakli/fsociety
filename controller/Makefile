CC     = gcc
CFLAGS = -std=c17 -Wall -Wextra -Werror -pedantic \
         -Wshadow -Wconversion -Wsign-conversion -Wformat=2 -Wundef \
         -Wstrict-prototypes -Wvla -Wcast-qual -Wpointer-arith -Wwrite-strings \
         -O2 -Iinclude
SRCS   = src/main.c src/client.c
TARGET = fsociety-controller

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET)

clean:
	rm -f $(TARGET)
