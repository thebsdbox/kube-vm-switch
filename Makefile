GO ?= go
CLANG ?= clang
CC ?= cc
PREFIX ?= /usr/local
DESTDIR ?=
BPF_TARGET ?= bpfel
BPF_SYS_INCLUDES ?= -I/usr/include/$(shell $(CC) -dumpmachine)

.PHONY: all build bpf test check integration integration-sudo install clean
all: bpf build

build:
	mkdir -p bin
	$(GO) build -o bin/kube-vm-switchd ./cmd/kube-vm-switchd
	$(GO) build -o bin/kube-vm-switchctl ./cmd/kube-vm-switchctl

bpf: build/switch.bpf.o

build/switch.bpf.o: bpf/switch.bpf.c
	mkdir -p build
	$(CLANG) -O2 -g -target $(BPF_TARGET) -Wall -Werror $(BPF_SYS_INCLUDES) -c $< -o $@

test:
	$(GO) test ./...

check: test
	$(GO) vet ./...

# Explicit opt-in: creates only isolated namespaces/veths; never uses a host NIC.
integration: all
	KUBE_VM_SWITCH_NETNS_TEST=1 $(GO) test -v -count=1 ./integration

# Build as the current user, elevate only the test binary, and set opt-in after
# sudo's environment filtering. Merely exporting it before sudo can yield SKIP.
integration-sudo: all
	$(GO) test -exec 'sudo env KUBE_VM_SWITCH_NETNS_TEST=1' -v -count=1 ./integration

install: all
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/lib/kube-vm-switch
	install -m 0755 bin/kube-vm-switchd bin/kube-vm-switchctl $(DESTDIR)$(PREFIX)/bin/
	install -m 0644 build/switch.bpf.o $(DESTDIR)$(PREFIX)/lib/kube-vm-switch/

clean:
	rm -rf bin build