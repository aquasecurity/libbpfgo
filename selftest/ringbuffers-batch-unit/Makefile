include ../common/Makefile

# Go's build cache does not see the C sources that main.go includes from
# outside the package, nor unit.h's own includes: without this a change to
# them would leave the old test binary in place. Their checksum in the flags
# makes the cache miss.
UNIT_SUM = $(shell cat unit.h ../../libbpfgo.c ../../libbpfgo.h | cksum | cut -d' ' -f1)

CGO_CFLAGS_STATIC = "-I$(abspath $(OUTPUT)) -I$(abspath ../common) -DUNIT_SUM=$(UNIT_SUM)"
CGO_CFLAGS_DYN = "-I. -I/usr/include/ -DUNIT_SUM=$(UNIT_SUM)"
