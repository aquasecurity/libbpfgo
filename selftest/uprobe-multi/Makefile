BASEDIR = $(abspath ../../)

OUTPUT = ../../output

LIBBPF_SRC = $(abspath ../../libbpf/src)
LIBBPF_OBJ = $(abspath $(OUTPUT)/libbpf.a)

CC = gcc
CLANG = clang
GO ?= go
PKGCONFIG = pkg-config

ARCH := $(shell uname -m | sed 's/x86_64/amd64/g; s/aarch64/arm64/g')

# libbpf

LIBBPF_OBJDIR = $(abspath ./$(OUTPUT)/libbpf)

CFLAGS = -g -O2 -Wall -fpie
LDFLAGS =

CGO_CFLAGS_STATIC = "-I$(abspath $(OUTPUT)) -I$(abspath ../common)"
# libbpf is always the static archive built from the submodule. The
# binaries are fully static, unless SHARED_DEPS=1: then they link libelf,
# zlib and libc as shared libraries.
ifeq ($(SHARED_DEPS),1)
CGO_LDFLAGS_STATIC = "$(LIBBPF_OBJDIR)/libbpf.a $(shell $(PKGCONFIG) --libs libelf zlib)"
CGO_EXTLDFLAGS_STATIC = '-w'
else
CGO_LDFLAGS_STATIC = "$(shell PKG_CONFIG_PATH=$(LIBBPF_OBJDIR) $(PKGCONFIG) --static --libs libbpf)"
CGO_EXTLDFLAGS_STATIC = '-w -extldflags "-static"'
endif

TEST = main

.PHONY: $(TEST)
.PHONY: $(TEST).go
.PHONY: $(TEST).bpf.c

all: $(TEST)-static

.PHONY: libbpfgo
.PHONY: libbpfgo-static

## libbpfgo

libbpfgo-static:
	$(MAKE) -C $(BASEDIR) libbpfgo-static

## test (bpf)

$(TEST).bpf.o: $(TEST).bpf.c
	$(CLANG) $(CFLAGS) -target bpf -D__TARGET_ARCH_$(ARCH) -I$(OUTPUT) -I$(abspath ../common) -c $< -o $@

## test deps

DEPS = ctest gotest

.PHONY: ctest
ctest:
	@if [ ! -x ctest ]; then \
		$(CLANG) -o ctest test.c; \
	fi

.PHONY: gotest
gotest:
	@if [ ! -x gotest ]; then \
		$(GO) build -o gotest test.go; \
	 fi

## test

.PHONY: $(TEST)-static

$(TEST)-static: libbpfgo-static | $(TEST).bpf.o $(DEPS)
	CC=$(CLANG) \
		CGO_CFLAGS=$(CGO_CFLAGS_STATIC) \
		CGO_LDFLAGS=$(CGO_LDFLAGS_STATIC) \
		GOOS=linux GOARCH=$(ARCH) \
		$(GO) build \
		-tags netgo -ldflags $(CGO_EXTLDFLAGS_STATIC) \
		-o $(TEST)-static ./$(TEST).go

## run

.PHONY: run
.PHONY: run-static

run: run-static

run-static: $(TEST)-static
	sudo ./run.sh $(TEST)-static

clean:
	rm -f *.o $(TEST)-static $(DEPS)
