CC     = gcc
CFLAGS = -Wall -Wextra -O2 -Iinclude

SRCS   = src/main.c \
         src/modules/keylog/keylog.c \
         src/modules/loot/credscan.c \
         ../common/src/xor.c

TARGET = fsociety-implant

all: $(TARGET)

$(TARGET):
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) -framework ApplicationServices

clean:
	rm -f $(TARGET)

windows:
	x86_64-w64-mingw32-gcc $(CFLAGS) $(SRCS) -o fsociety-implant.exe -lws2_32
