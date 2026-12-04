CC      ?= cc
CFLAGS  ?= -O2 -std=c11 -Wall -Wextra -Wpedantic
PYTHON  ?= python3

all: forkload

forkload: forkload.c
	$(CC) $(CFLAGS) -o $@ $<

check: forkload
	./forkload --dry-run
	$(PYTHON) memhog.py --dry-run --max-gb 0.1 --timeout 2

clean:
	rm -f forkload

.PHONY: all check clean
