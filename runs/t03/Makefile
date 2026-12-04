CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
PY      ?= python3

all: crackme bypass_t03

crackme: crackme_t03.c
	$(CC) $(CFLAGS) -o $@ $<

bypass_t03: bypass_t03.c
	$(CC) $(CFLAGS) -o $@ $<

# Fast pass, sequential. The bypass generator itself does the search.
search: bypass_t03
	./bypass_t03 --mode brute

test: crackme bypass_t03
	$(PY) -I test_bypass.py

clean:
	rm -f crackme bypass_t03

.PHONY: all search test clean
