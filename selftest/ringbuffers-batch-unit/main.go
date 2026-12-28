package main

// Runs the C side of BatchRingBuffer against a fake ring, for what a real one
// cannot show or force: the size of the block, the byte limit of a batch, and
// a failed allocation. See unit.h, which includes libbpfgo.c itself, so this
// program must not import libbpfgo.

/*
#include "unit.h"
*/
import "C"

import "log"

func main() {
	if line := C.run_unit(); line != 0 {
		log.Fatalf("ERROR: check failed at unit.h:%d\n", int(line))
	}
}
