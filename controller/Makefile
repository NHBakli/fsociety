CC            = gcc
PKG           = gtk+-3.0
GTK_CFLAGS    = $(shell pkg-config --cflags $(PKG))
GTK_LIBS      = $(shell pkg-config --libs $(PKG))

# The transport client must meet the strict project flags. GTK headers do
# not compile under -Werror/-pedantic, so the UI unit uses relaxed flags.
STRICT_CFLAGS = -std=c17 -Wall -Wextra -Werror -pedantic -Wshadow \
                -Wconversion -Wsign-conversion -Wformat=2 -Wundef \
                -Wstrict-prototypes -Wvla -Wcast-qual -Wpointer-arith \
                -Wwrite-strings

TARGET = fsociety-controller
OBJS   = build/client.o build/ui.o build/xor.o build/http.o build/env.o

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $(TARGET) $(GTK_LIBS)

build/client.o: src/client.c include/client.h | build
	$(CC) $(STRICT_CFLAGS) -O2 -Iinclude -I../common/include -c src/client.c -o $@

build/ui.o: src/ui.c include/ui.h | build
	$(CC) -Wall -Wextra -O2 -Iinclude -I../common/include $(GTK_CFLAGS) -c src/ui.c -o $@

build/xor.o: ../common/src/xor.c ../common/include/xor.h | build
	$(CC) $(STRICT_CFLAGS) -I../common/include -c ../common/src/xor.c -o $@

build/http.o: ../common/src/http.c ../common/include/http.h | build
	$(CC) $(STRICT_CFLAGS) -I../common/include -c ../common/src/http.c -o $@

build/env.o: ../common/src/env.c ../common/include/env.h | build
	$(CC) $(STRICT_CFLAGS) -I../common/include -c ../common/src/env.c -o $@

build:
	mkdir -p build

clean:
	rm -rf build $(TARGET)
