package main

import "C"

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	bpf "github.com/aquasecurity/libbpfgo"
	"github.com/aquasecurity/libbpfgo/selftest/common"
)

const (
	pollMs     = 20
	idleWaitMs = 2000
)

type config struct {
	Tgid    uint32
	Count   uint32
	NoForce uint32
}

var (
	module    *bpf.Module
	configMap *bpf.BPFMap
	idleMap   *bpf.BPFMap
	failsMap  *bpf.BPFMap
)

func setConfig(count uint32, noForce bool) {
	cfg := config{Tgid: uint32(os.Getpid()), Count: count}
	if noForce {
		cfg.NoForce = 1
	}
	key := uint32(0)
	if err := configMap.Update(unsafe.Pointer(&key), unsafe.Pointer(&cfg)); err != nil {
		common.Error(err)
	}
}

func getppid(times int) {
	for i := 0; i < times; i++ {
		syscall.Getppid()
	}
}

// trigger makes the BPF program submit count records per call, calls times.
func trigger(count uint32, times int) {
	setConfig(count, false)
	getppid(times)
}

// checkNoOutputFails fails the test if the BPF side could not submit a
// record, so missing records are not blamed on the reader.
func checkNoOutputFails() {
	key := uint32(0)
	v, err := failsMap.GetValue(unsafe.Pointer(&key))
	if err != nil {
		common.Error(err)
	}
	if n := u64(v); n != 0 {
		common.Error(fmt.Errorf("bpf_ringbuf_output failed %d times", n))
	}
}

func resetOutputFails() {
	key, zero := uint32(0), uint64(0)
	if err := failsMap.Update(unsafe.Pointer(&key), unsafe.Pointer(&zero)); err != nil {
		common.Error(err)
	}
}

func expectClosed(ch chan []byte) {
	select {
	case b, ok := <-ch:
		if ok {
			common.Error(fmt.Errorf("unexpected record of %d bytes, want a closed channel", len(b)))
		}
	case <-time.After(time.Second):
		common.Error(fmt.Errorf("channel left open"))
	}
}

func idleFlag() uint32 {
	key := uint32(0)
	v, err := idleMap.GetValue(unsafe.Pointer(&key))
	if err != nil {
		common.Error(err)
	}
	return *(*uint32)(unsafe.Pointer(&v[0]))
}

// u64 reads a native-endian u64, as BPF wrote it (binary.NativeEndian
// needs Go 1.21; CI builds the selftests from Go 1.18).
func u64(b []byte) uint64 {
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

func recordSize(s uint64) int {
	return int(16 + (s*37%127)*16)
}

// check validates one record and returns its sequence number.
func check(b []byte, want uint64, haveWant bool) uint64 {
	if len(b) < 16 {
		common.Error(fmt.Errorf("record too short: %d bytes", len(b)))
	}
	s := u64(b)
	if haveWant && s != want {
		common.Error(fmt.Errorf("record out of order: got seq %d, want %d", s, want))
	}
	if len(b) != recordSize(s) {
		common.Error(fmt.Errorf("seq %d: got %d bytes, want %d", s, len(b), recordSize(s)))
	}
	if tail := u64(b[len(b)-8:]); tail != ^s {
		common.Error(fmt.Errorf("seq %d: bad tail %#x", s, tail))
	}
	// Records share one Go block: a capped slice keeps append from
	// overwriting the record after it.
	if cap(b) != len(b) {
		common.Error(fmt.Errorf("seq %d: cap %d != len %d", s, cap(b), len(b)))
	}
	return s
}

// receive reads n records in order, failing after timeout.
func receive(ch chan []byte, n int, timeout time.Duration) {
	deadline := time.After(timeout)
	var next uint64
	for i := 0; i < n; i++ {
		select {
		case b, ok := <-ch:
			if !ok {
				common.Error(fmt.Errorf("channel closed after %d of %d records", i, n))
			}
			next = check(b, next, i > 0) + 1
		case <-deadline:
			common.Error(fmt.Errorf("got %d of %d records in %v", i, n, timeout))
		}
	}
}

func expectNoRecord(ch chan []byte, wait time.Duration) {
	select {
	case b := <-ch:
		common.Error(fmt.Errorf("unexpected record of %d bytes", len(b)))
	case <-time.After(wait):
	}
}

func newReader(ch chan []byte, closeOnStop bool) *bpf.BatchRingBuffer {
	rb, err := module.InitBatchRingBuf("events", ch, closeOnStop)
	if err != nil {
		common.Error(err)
	}
	return rb
}

func testInitErrors() {
	if _, err := module.InitBatchRingBuf("no_such_map", make(chan []byte), true); err == nil {
		common.Error(fmt.Errorf("InitBatchRingBuf: no error for a missing map"))
	}
	if _, err := module.InitBatchRingBuf("events", nil, true); err == nil {
		common.Error(fmt.Errorf("InitBatchRingBuf: no error for a nil channel"))
	}

	rb := newReader(make(chan []byte), true)
	defer rb.Close()
	if err := rb.WakeWhenIdle(configMap, 0, idleWaitMs); err == nil {
		common.Error(fmt.Errorf("WakeWhenIdle: no error for a map that is not global data"))
	}
	rodata, err := module.GetMap(".rodata")
	if err != nil {
		common.Error(err)
	}
	if err := rb.WakeWhenIdle(rodata, 0, idleWaitMs); err == nil {
		common.Error(fmt.Errorf("WakeWhenIdle: no error for read-only .rodata"))
	}
	for _, off := range []int{-4, 2, 4} {
		if err := rb.WakeWhenIdle(idleMap, off, idleWaitMs); err == nil {
			common.Error(fmt.Errorf("WakeWhenIdle: no error for offset %d", off))
		}
	}
}

// testLargeBurst queues more records than one batch takes (4096) and more
// bytes than the first C block (64 KiB) before reading starts.
func testLargeBurst() {
	const perCall, calls = 256, 40 // 10240 records, about 10 MiB
	ch := make(chan []byte, 64)
	rb := newReader(ch, true)
	defer rb.Close()

	trigger(perCall, calls)
	checkNoOutputFails()
	rb.Poll(pollMs)
	receive(ch, perCall*calls, 10*time.Second)
	expectNoRecord(ch, 5*pollMs*time.Millisecond)

	// Records submitted without a wakeup arrive within a poll period.
	trigger(3, 1)
	receive(ch, 3, time.Second)

	if lost := rb.Lost(); lost != 0 {
		common.Error(fmt.Errorf("Lost() = %d, want 0", lost))
	}

	rb.Stop()
	expectClosed(ch)
}

// testSharedChannel checks that a reader created with closeOnStop=false
// leaves the channel open, so a second reader can keep using it.
func testSharedChannel() {
	ch := make(chan []byte, 16)
	rb := newReader(ch, false)
	rb.Poll(pollMs)
	trigger(2, 1)
	receive(ch, 2, time.Second)
	rb.Close()

	select {
	case _, ok := <-ch:
		if !ok {
			common.Error(fmt.Errorf("channel closed by Stop without closeOnStop"))
		}
		common.Error(fmt.Errorf("unexpected record after Close"))
	default:
	}

	owner := newReader(ch, true)
	owner.Poll(pollMs)
	trigger(2, 1)
	receive(ch, 2, time.Second)
	owner.Close()
	expectClosed(ch)
}

// testStopUnread checks that Stop returns while the poll goroutine is
// blocked sending to a channel nobody reads.
func testStopUnread() {
	ch := make(chan []byte)
	rb := newReader(ch, true)
	trigger(100, 1)
	rb.Poll(pollMs)
	// After one receive from the unbuffered channel, the poll goroutine
	// is sending the next record when Stop comes.
	receive(ch, 1, time.Second)

	done := make(chan struct{})
	go func() {
		rb.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		common.Error(fmt.Errorf("Stop blocked with an unread channel"))
	}
	rb.Close()
}

// testWakeWhenIdle checks that an idle reader sets the flag, that records
// then wake it well before its idle timeout, and that a burst of wakeups
// sends it back to timed polls.
func testWakeWhenIdle() {
	ch := make(chan []byte, 1024)
	rb := newReader(ch, true)
	defer rb.Close()
	if err := rb.WakeWhenIdle(idleMap, 0, idleWaitMs); err != nil {
		common.Error(err)
	}
	rb.Poll(pollMs)

	waitFlag := func(want uint32) {
		deadline := time.Now().Add(2 * time.Second)
		for idleFlag() != want {
			if time.Now().After(deadline) {
				common.Error(fmt.Errorf("idle flag stayed %d, want %d", idleFlag(), want))
			}
			time.Sleep(time.Millisecond)
		}
	}

	waitFlag(1)

	// The reader really sleeps: a record that does not force a wakeup
	// waits for the idle timeout instead of the next poll period.
	setConfig(1, true)
	start := time.Now()
	getppid(1)
	expectNoRecord(ch, idleWaitMs/4*time.Millisecond)
	receive(ch, 1, idleWaitMs*time.Millisecond)
	if d := time.Since(start); d < idleWaitMs/2*time.Millisecond {
		common.Error(fmt.Errorf("unforced record took %v, want about the %d ms idle timeout", d, idleWaitMs))
	}
	waitFlag(1)

	for i := 0; i < 3; i++ {
		// Wakeups further apart than a poll period keep the reader asleep.
		time.Sleep(5 * pollMs * time.Millisecond)
		start := time.Now()
		trigger(1, 1)
		receive(ch, 1, idleWaitMs/4*time.Millisecond)
		if d := time.Since(start); d > idleWaitMs/4*time.Millisecond {
			common.Error(fmt.Errorf("record took %v while the reader slept", d))
		}
	}

	// Wakeups closer than a poll period: the reader returns to polling.
	cleared := false
	for i := 0; i < 200 && !cleared; i++ {
		trigger(1, 1)
		time.Sleep(time.Millisecond)
		cleared = idleFlag() == 0
	}
	if !cleared {
		common.Error(fmt.Errorf("idle flag not cleared by rapid wakeups"))
	}
	// Drain what the burst produced, then the reader goes idle again.
	for drained := false; !drained; {
		select {
		case <-ch:
		case <-time.After(5 * pollMs * time.Millisecond):
			drained = true
		}
	}
	waitFlag(1)
}

// testBatchCap keeps the ring full from several threads, so the reader
// always finds new data. It must still return to Go once per batch and
// deliver while the producers run; a reader without the cap stays in
// libbpf until they stop.
func testBatchCap() {
	const producers, window = 3, 500 * time.Millisecond
	ch := make(chan []byte, 4096)
	rb := newReader(ch, true)
	defer rb.Close()

	var got int64
	counted := make(chan struct{})
	go func() {
		defer close(counted)
		for b := range ch { // closed by Stop
			if len(b) < 16 {
				common.Error(fmt.Errorf("record too short: %d bytes", len(b)))
			}
			atomic.AddInt64(&got, 1)
		}
	}()

	setConfig(512, false)
	rb.Poll(pollMs)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < producers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			for {
				select {
				case <-stop:
					return
				default:
					syscall.Getppid()
				}
			}
		}()
	}
	time.Sleep(window)
	during := atomic.LoadInt64(&got)
	close(stop)
	wg.Wait()

	rb.Stop()
	<-counted
	// The producers filled the ring on purpose; seq is shared by their
	// threads, so order is not checked here.
	resetOutputFails()
	if during == 0 {
		common.Error(fmt.Errorf("no record in %v while %d threads kept the ring full: the reader did not return to Go per batch", window, producers))
	}
}

func main() {
	// One thread makes every getppid, so records come in seq order.
	runtime.LockOSThread()

	var err error
	module, err = bpf.NewModuleFromFile("main.bpf.o")
	if err != nil {
		common.Error(err)
	}
	defer module.Close()

	if err = module.BPFLoadObject(); err != nil {
		common.Error(err)
	}
	if configMap, err = module.GetMap("config"); err != nil {
		common.Error(err)
	}
	if idleMap, err = module.GetMap(".data.idle"); err != nil {
		common.Error(err)
	}
	if failsMap, err = module.GetMap("out_fails"); err != nil {
		common.Error(err)
	}
	prog, err := module.GetProgram("trigger")
	if err != nil {
		common.Error(err)
	}
	if _, err = prog.AttachGeneric(); err != nil {
		common.Error(err)
	}

	testInitErrors()
	testLargeBurst()
	testSharedChannel()
	testStopUnread()
	testWakeWhenIdle()
	testBatchCap()

	// Stop and Close in any order and any number of times; Module.Close
	// (deferred) closes the reader once more.
	rb := newReader(make(chan []byte), true)
	rb.Poll(pollMs)
	rb.Stop()
	rb.Stop()
	rb.Close()
	rb.Close()
	rb.Stop()
}
