CC     = gcc
CFLAGS = -Wall -Wextra -O2 -Iinclude
GTK_FLAGS = $(shell pkg-config --cflags --libs gtk+-3.0)
SRCS   = src/client.c src/ui.c
TARGET = fsociety-controller

all: $(TARGET)

$(TARGET):
	$(CC) $(CFLAGS) $(GTK_FLAGS) $(SRCS) -o $(TARGET)

clean:
	rm -f $(TARGET)
