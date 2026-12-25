package main

import "C"

import (
	"errors"
	"fmt"
	"syscall"

	bpf "github.com/aquasecurity/libbpfgo"
	"github.com/aquasecurity/libbpfgo/selftest/common"
)

// returns is a program that returns v: r0 = v, exit.
func returns(v int32) []bpf.BPFInsn {
	return []bpf.BPFInsn{
		{Code: 0xb7, Imm: v}, // BPF_ALU64 | BPF_MOV | BPF_K
		{Code: 0x95},         // BPF_JMP | BPF_EXIT
	}
}

// padded is returns(v) with n instructions: it repeats r0 = v before exit.
func padded(v int32, n int) []bpf.BPFInsn {
	insns := make([]bpf.BPFInsn, 0, n)
	for len(insns) < n-1 {
		insns = append(insns, returns(v)[0])
	}

	return append(insns, returns(v)[1])
}

// loadOnly loads only the program name, with the instructions body returns for
// its instruction count, and returns the error of BPFLoadObject.
func loadOnly(name string, body func(n int) []bpf.BPFInsn) error {
	bpfModule, err := bpf.NewModuleFromFile("main.bpf.o")
	if err != nil {
		common.Error(err)
	}
	defer bpfModule.Close()

	it := bpfModule.Iterator()
	for prog := it.NextProgram(); prog != nil; prog = it.NextProgram() {
		if err := prog.SetAutoload(prog.Name() == name); err != nil {
			common.Error(err)
		}
	}
	if err := bpfModule.BPFPrepareObject(); err != nil {
		common.Error(err)
	}

	prog, err := bpfModule.GetProgram(name)
	if err != nil {
		common.Error(err)
	}
	if err := prog.SetInsns(body(prog.InsnCnt())); err != nil {
		common.Error(err)
	}

	return bpfModule.BPFLoadObject()
}

// testKeptInfo checks what SetInsns documents for a program that loads: the
// kernel checks the new instructions against the line and function info of the
// old ones.
func testKeptInfo() {
	short := func(int) []bpf.BPFInsn { return returns(7) }
	sameLen := func(n int) []bpf.BPFInsn { return padded(7, n) }

	if err := loadOnly("longer", short); !errors.Is(err, syscall.EINVAL) {
		common.Error(fmt.Errorf("load with a shorter body: %v, EINVAL expected", err))
	}
	if err := loadOnly("longer", sameLen); err != nil {
		common.Error(fmt.Errorf("load with a body of the same length: %w", err))
	}
	if err := loadOnly("with_subprog", sameLen); !errors.Is(err, syscall.EINVAL) {
		common.Error(fmt.Errorf("load without the subprogram: %v, EINVAL expected", err))
	}
}

func main() {
	testKeptInfo()

	bpfModule, err := bpf.NewModuleFromFile("main.bpf.o")
	if err != nil {
		common.Error(err)
	}
	defer bpfModule.Close()

	replaced, err := bpfModule.GetProgram("replaced")
	if err != nil {
		common.Error(err)
	}
	notLoaded, err := bpfModule.GetProgram("not_loaded")
	if err != nil {
		common.Error(err)
	}
	if err := notLoaded.SetAutoload(false); err != nil {
		common.Error(err)
	}

	if err := bpfModule.BPFPrepareObject(); err != nil {
		common.Error(err)
	}

	if n := notLoaded.InsnCnt(); n <= 2 {
		common.Error(fmt.Errorf("not_loaded has %d instructions, more than 2 expected", n))
	}
	if err := notLoaded.SetInsns(returns(0)); err != nil {
		common.Error(err)
	}
	if n := notLoaded.InsnCnt(); n != 2 {
		common.Error(fmt.Errorf("not_loaded has %d instructions after SetInsns, 2 expected", n))
	}

	if err := replaced.SetInsns(returns(7)); err != nil {
		common.Error(err)
	}
	if err := replaced.SetInsns(nil); !errors.Is(err, syscall.EINVAL) {
		common.Error(fmt.Errorf("SetInsns with no instructions: %v, EINVAL expected", err))
	}
	if err := replaced.SetInsns([]bpf.BPFInsn{{Code: 0xb7, DstReg: 16}}); !errors.Is(err, syscall.EINVAL) {
		common.Error(fmt.Errorf("SetInsns with register 16: %v, EINVAL expected", err))
	}
	if n := replaced.InsnCnt(); n != 2 {
		common.Error(fmt.Errorf("replaced has %d instructions after the refused calls, 2 expected", n))
	}

	if err := bpfModule.BPFLoadObject(); err != nil {
		common.Error(err)
	}

	if fd := notLoaded.FileDescriptor(); fd >= 0 {
		common.Error(fmt.Errorf("not_loaded has fd %d, it should not be loaded", fd))
	}

	opts := bpf.RunOpts{
		DataIn:      make([]byte, 16),
		DataSizeIn:  16,
		DataOut:     make([]byte, 32),
		DataSizeOut: 32,
		Repeat:      1,
	}
	if err := replaced.Run(&opts); err != nil {
		common.Error(err)
	}
	if opts.RetVal != 7 {
		common.Error(fmt.Errorf("replaced returned %d, 7 expected", opts.RetVal))
	}

	if err := replaced.SetInsns(returns(8)); !errors.Is(err, syscall.EBUSY) {
		common.Error(fmt.Errorf("SetInsns after load: %v, EBUSY expected", err))
	}
}
