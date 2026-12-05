CLANG ?= clang
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

.PHONY: all clean vmlinux

all: sentinalx_lsm.bpf.o

vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

sentinalx_lsm.bpf.o: sentinalx_lsm.bpf.c vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -I. -c $< -o $@
	$(BPFTOOL) gen skeleton $@ > sentinalx_lsm.skel.h

clean:
	rm -f sentinalx_lsm.bpf.o sentinalx_lsm.skel.h vmlinux.h
