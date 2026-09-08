package main

import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	bpf "github.com/aquasecurity/libbpfgo"
	"github.com/aquasecurity/libbpfgo/selftest/common"
)

const (
	deviceName        = "lo"
	missingDeviceName = "libbpfgo-no-such-dev"
)

func main() {
	bpfModule, err := bpf.NewModuleFromFile("main.bpf.o")
	if err != nil {
		common.Error(err)
	}
	defer bpfModule.Close()

	// a program in a legacy "tc" section can use tcx once its expected attach
	// type is set, which has to happen before the object is loaded
	egressProg, err := bpfModule.GetProgram("target_egress")
	if err != nil {
		common.Error(err)
	}
	if err := egressProg.SetExpectedAttachType(bpf.BPFAttachTypeTCXEgress); err != nil {
		common.Error(err)
	}

	err = bpfModule.BPFLoadObject()
	if err != nil {
		common.Error(err)
	}

	tcxProg, err := bpfModule.GetProgram("target")
	if tcxProg == nil {
		common.Error(err)
	}

	// attaching to an unknown device must fail instead of panicking
	if _, err := tcxProg.AttachTCX(missingDeviceName); err == nil {
		common.Error(fmt.Errorf("attaching tcx to %s should have failed", missingDeviceName))
	}

	// a program without a tcx expected attach type must be refused before the
	// kernel is asked, which would only answer EINVAL
	legacyProg, err := bpfModule.GetProgram("legacy_tc")
	if err != nil {
		common.Error(err)
	}
	_, err = legacyProg.AttachTCX(deviceName)
	if err == nil {
		common.Error(errors.New("attaching tcx with a legacy tc program should have failed"))
	}
	if !strings.Contains(err.Error(), "expected attach type") {
		common.Error(fmt.Errorf("legacy tc program refused for another reason: %w", err))
	}

	// the egress link stays attached until the module is closed
	egressLink, err := egressProg.AttachTCX(deviceName)
	if err != nil {
		common.Error(err)
	}
	if egressLink.FileDescriptor() < 0 {
		common.Error(errors.New("tcx egress link has an invalid file descriptor"))
	}

	link, err := tcxProg.AttachTCX(deviceName)
	if err != nil {
		common.Error(err)
	}
	if link.FileDescriptor() < 0 {
		common.Error(errors.New("tcx link has an invalid file descriptor"))
	}

	eventsChannel := make(chan []byte)
	rb, err := bpfModule.InitRingBuf("events", eventsChannel)
	if err != nil {
		common.Error(err)
	}

	rb.Poll(300)
	numberOfEventsReceived := 0
	go func() {
		_, err := exec.Command("ping", "localhost", "-c", "10").Output()
		if err != nil {
			common.Error(err)
		}
	}()

recvLoop:

	for {
		b := <-eventsChannel
		if binary.LittleEndian.Uint32(b) != 2021 {
			common.Error(fmt.Errorf("invalid data retrieved: %v", b))
		}
		numberOfEventsReceived++
		if numberOfEventsReceived > 5 {
			break recvLoop
		}
	}

	// destroying the link must detach the program: once the events sent
	// before the detach are drained, new traffic must not produce any
	if err := link.Destroy(); err != nil {
		common.Error(err)
	}
	drainEvents(eventsChannel, 300*time.Millisecond)
	if err := exec.Command("ping", "localhost", "-c", "2").Run(); err != nil {
		common.Error(err)
	}
	select {
	case b := <-eventsChannel:
		common.Error(fmt.Errorf("received an event after the tcx link was destroyed: %v", b))
	case <-time.After(500 * time.Millisecond):
	}

	rb.Stop()
	rb.Close()
}

// drainEvents reads events until none arrives for the given duration.
func drainEvents(events <-chan []byte, quiet time.Duration) {
	for {
		select {
		case <-events:
		case <-time.After(quiet):
			return
		}
	}
}
