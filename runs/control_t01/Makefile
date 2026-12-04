CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -Wshadow -Wformat=2
TARGET   = control_t01

.PHONY: all re clean test loopback

all: $(TARGET)

$(TARGET): control_t01.c
	$(CC) $(CFLAGS) -o $@ $<

re: clean all

test: $(TARGET)
	./$(TARGET) --self-test

loopback: $(TARGET)
	bash ./loopback_test.sh

clean:
	rm -f $(TARGET)
	rm -f /tmp/.kill /tmp/.control_t01.lock \
	      /tmp/.control_t01-log /tmp/.control_t01-cmd.log
