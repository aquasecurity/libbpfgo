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

func main() {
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
