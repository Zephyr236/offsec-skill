CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
LDFLAGS ?=
TARGET  := t01_agent

# ---- Defaults: spec values. Override on the command line, e.g.
#      make C2_HOST=127.0.0.1 C2_PORT=4445 HEARTBEAT_SEC=2
C2_HOST       ?= 10.10.10.20
C2_PORT       ?= 4444
HEARTBEAT_SEC ?= 30
RECONNECT_SEC ?= 5
KILL_FILE     ?= /tmp/.kill

DEFS := -DC2_HOST='"$(C2_HOST)"' \
        -DC2_PORT=$(C2_PORT) \
        -DHEARTBEAT_SEC=$(HEARTBEAT_SEC) \
        -DRECONNECT_SEC=$(RECONNECT_SEC) \
        -DKILL_FILE='"$(KILL_FILE)"'

all: $(TARGET)

$(TARGET): t01_agent.c
	$(CC) $(CFLAGS) $(DEFS) -o $@ $< $(LDFLAGS)

# Fully static build; useful when moving the binary between lab VMs.
static: t01_agent.c
	$(CC) $(CFLAGS) $(DEFS) -static -o $(TARGET) $< $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all static clean
