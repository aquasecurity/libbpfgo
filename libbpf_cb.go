package libbpfgo

import (
	"unsafe"

	"C"
)

// revive:disable

// This callback definition needs to be in a different file from where it is declared in C
// Otherwise, multiple definition compilation error will occur

// A panic in a callback would crash the whole process, so data for a slot which
// doesn't hold the expected type is dropped.

//export perfCallback
func perfCallback(ctx unsafe.Pointer, cpu C.int, data unsafe.Pointer, size C.int) {
	pb, ok := eventChannels.get(uint(uintptr(ctx))).(*PerfBuffer)
	if !ok {
		return
	}
	pb.eventsChan <- C.GoBytes(data, size)
}

//export perfLostCallback
func perfLostCallback(ctx unsafe.Pointer, cpu C.int, cnt C.ulonglong) {
	pb, ok := eventChannels.get(uint(uintptr(ctx))).(*PerfBuffer)
	if !ok {
		return
	}
	if pb.lostChan != nil {
		pb.lostChan <- uint64(cnt)
	}
}

//export ringbufferCallback
func ringbufferCallback(ctx unsafe.Pointer, data unsafe.Pointer, size C.int) C.int {
	ch, ok := eventChannels.get(uint(uintptr(ctx))).(chan []byte)
	if !ok {
		return C.int(0)
	}
	ch <- C.GoBytes(data, size)

	return C.int(0)
}

// revive:enable
