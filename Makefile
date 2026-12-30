CC      ?= gcc
CFLAGS  ?= -std=c11 -Wall -Wextra -Werror -O2 -Isrc
SRC      = src/crc32.c src/sha256.c src/bootloader.c
TEST_BIN = build/test_bootloader

.PHONY: all test clean

all: $(TEST_BIN)

$(TEST_BIN): $(SRC) tests/test_bootloader.c src/crc32.h src/sha256.h src/bootloader.h
	mkdir -p build
	$(CC) $(CFLAGS) $(SRC) tests/test_bootloader.c -o $(TEST_BIN)

test: $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -rf build
