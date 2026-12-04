PS5_PAYLOAD_SDK ?= /home/netham45/lkl-dumpimpl-recorder/.sdk/

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELF := eapdump.elf
CFLAGS := -Wall -Werror -g -I../../include

all: $(ELF)

$(ELF): main.c handler.S
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(ELF)

.PHONY: all clean
