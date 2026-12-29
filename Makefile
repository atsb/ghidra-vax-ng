# Self-Contained Makefile for ghidra-vax-ng (requires only stock GHIDRA_INSTALL_DIR + JDK)

all:
	./build.sh all

install:
	./build.sh install

test:
	./build.sh test

clean:
	./build.sh clean

.PHONY: all install test clean
