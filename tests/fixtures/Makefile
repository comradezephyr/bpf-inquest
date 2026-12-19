# Build the C eBPF fixtures.
#
# Requires a privileged host and clang with a BPF target.
#
#   sudo apt-get install clang llvm libbpf-dev bpftool
#   make
#
CLANG ?= clang
ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
BPF_ARCH := x86
else ifeq ($(ARCH),aarch64)
BPF_ARCH := arm64
else
$(error unsupported architecture $(ARCH))
endif

SRC := $(wildcard src/*.bpf.c)
OBJ := $(patsubst src/%.bpf.c,out/%.bpf.o,$(SRC))
VMLINUX := out/vmlinux.h

all: check $(OBJ)

check:
	@$(CLANG) -print-targets | grep -qw bpf || \
		(echo "clang has no BPF target (install llvm/clang with BPF support)" >&2; exit 1)
	@test -e /sys/kernel/btf/vmlinux || \
		(echo "/sys/kernel/btf/vmlinux missing (CONFIG_DEBUG_INFO_BTF)" >&2; exit 1)

$(VMLINUX):
	@mkdir -p out
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

out/%.bpf.o: src/%.bpf.c $(VMLINUX)
	@mkdir -p out
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(BPF_ARCH) \
		-Iout -I/usr/include -c $< -o $@

clean:
	rm -rf out

.PHONY: all check clean
