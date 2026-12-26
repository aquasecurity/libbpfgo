package main

// #include <bpf/libbpf.h>
import "C"

import (
	"fmt"

	"github.com/aquasecurity/libbpfgo"
)

// main prints the libbpf version libbpfgo was built for and the one the
// program runs with. run.sh builds it in ways that libbpfgo must refuse.
func main() {
	fmt.Printf("built for libbpf %s, running with libbpf %s\n",
		libbpfgo.LibbpfVersionString(), C.GoString(C.libbpf_version_string()))
}
