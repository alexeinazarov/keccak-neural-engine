CFLAGS ?= -O3 -std=c11 -Wall -Wextra -Werror -fno-lto
native: native.c kernel.c
	$(CC) $(CFLAGS) native.c kernel.c -o native
kernel.c: generate.py
	python3 generate.py
