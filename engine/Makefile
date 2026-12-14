CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Wno-unused-parameter
LDFLAGS ?= -lssl -lcrypto

all: ../build/mice-engine

../build/mice-engine: mice_engine.c mice_rtp_dtls.h mice_lpcm_inject.h
	mkdir -p ../build
	$(CC) $(CFLAGS) -o $@ mice_engine.c $(LDFLAGS)

clean:
	rm -f ../build/mice-engine

.PHONY: all clean
