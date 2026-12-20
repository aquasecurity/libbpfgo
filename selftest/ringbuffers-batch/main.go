package main

import "C"

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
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
	Ring2   uint32
	Wakeup  uint32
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
	writeConfig(configMap, cfg)
}

func writeConfig(m *bpf.BPFMap, cfg config) {
	key := uint32(0)
	if err := m.Update(unsafe.Pointer(&key), unsafe.Pointer(&cfg)); err != nil {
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
	_, _, line, _ := runtime.Caller(1)
	select {
	case b, ok := <-ch:
		if ok {
			common.Error(fmt.Errorf("line %d: unexpected record of %d bytes, want a closed channel", line, len(b)))
		}
	case <-time.After(time.Second):
		common.Error(fmt.Errorf("line %d: channel left open", line))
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

// u64 reads a native-endian u64, as BPF wrote it, from any alignment, such
// as a record's tail (binary.NativeEndian needs Go 1.21; CI builds the selftests from 1.18).
func u64(b []byte) uint64 {
	var v uint64
	copy((*[8]byte)(unsafe.Pointer(&v))[:], b)
	return v
}

func recordSize(s uint64) int {
	return int(16 + s*37%2017)
}

// check validates one record and returns its sequence number.
func check(b []byte, want uint64, haveWant bool) uint64 {
	if len(b) < 16 {
		common.Error(fmt.Errorf("record too short: %d bytes", len(b)))
	}
	// Each entry is padded, so a record after one of odd size still starts
	// 8-byte aligned, as it does in the ring, and its seq reads directly.
	if p := uintptr(unsafe.Pointer(&b[0])); p%8 != 0 {
		common.Error(fmt.Errorf("record at %#x is not 8-byte aligned", p))
	}
	s := *(*uint64)(unsafe.Pointer(&b[0]))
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

// drainRing empties the events ring with a reader of its own, so records a
// test left behind do not reach the next test's reader.
func drainRing() {
	ch := make(chan []byte, 4096)
	rb := newReader(ch, true)
	startPoll(rb)
	for drained := false; !drained; {
		select {
		case <-ch:
		case <-time.After(5 * pollMs * time.Millisecond):
			drained = true
		}
	}
	rb.Close()
}

func startPoll(rb *bpf.BatchRingBuffer) {
	_, _, line, _ := runtime.Caller(1)
	if err := rb.Poll(pollMs); err != nil {
		common.Error(fmt.Errorf("line %d: %w", line, err))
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
	// 0 would busy-loop, a negative or narrowed-negative one wait forever.
	tooBig := int64(math.MaxInt32) + 1 // a variable: on 32-bit int it wraps
	for _, ms := range []int{0, -1, int(tooBig)} {
		if err := rb.WakeWhenIdle(idleMap, 0, ms); err == nil {
			common.Error(fmt.Errorf("WakeWhenIdle: no error for idle timeout %d ms", ms))
		}
	}

	// Poll(0) would spin and Poll(-1) never wake for records submitted
	// without a wakeup, so Stop would hang.
	for _, ms := range []int{0, -1, int(tooBig)} {
		if err := rb.Poll(ms); err == nil {
			common.Error(fmt.Errorf("Poll: no error for timeout %d ms", ms))
		}
	}

	// Close closes an owned channel even if the reader never polled, so a
	// consumer ranging over it ends.
	ch := make(chan []byte)
	unpolled := newReader(ch, true)
	unpolled.Close()
	expectClosed(ch)
	if err := unpolled.WakeWhenIdle(idleMap, 0, idleWaitMs); err == nil {
		common.Error(fmt.Errorf("WakeWhenIdle: no error on a closed reader"))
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
	startPoll(rb)
	receive(ch, perCall*calls, 10*time.Second)
	expectNoRecord(ch, 5*pollMs*time.Millisecond)

	// Records submitted without a wakeup arrive within a poll period.
	trigger(3, 1)
	receive(ch, 3, time.Second)

	if lost := rb.Lost(); lost != 0 {
		common.Error(fmt.Errorf("Lost() = %d, want 0", lost))
	}
	if err := rb.Err(); err != nil {
		common.Error(fmt.Errorf("Err() = %v, want nil", err))
	}

	rb.Stop()
	expectClosed(ch)
}

// testSharedChannel checks that a reader created with closeOnStop=false
// leaves the channel open, so a second reader can keep using it.
func testSharedChannel() {
	ch := make(chan []byte, 16)
	rb := newReader(ch, false)
	startPoll(rb)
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
	startPoll(owner)
	trigger(2, 1)
	receive(ch, 2, time.Second)
	owner.Close()
	expectClosed(ch)
}

// testWakeupProducers reads with a poll timeout far above the test's waits:
// a record submitted with flags 0 wakes the reader at once, one submitted
// with BPF_RB_NO_WAKEUP waits for the timeout.
func testWakeupProducers() {
	ch := make(chan []byte, 16)
	rb := newReader(ch, true)
	if err := rb.Poll(idleWaitMs); err != nil {
		common.Error(err)
	}
	time.Sleep(5 * pollMs * time.Millisecond) // the reader waits in epoll

	for i := 0; i < 3; i++ {
		writeConfig(configMap, config{Tgid: uint32(os.Getpid()), Count: 1, Wakeup: 1})
		getppid(1)
		receive(ch, 1, idleWaitMs/4*time.Millisecond)
	}

	// Only the upper bound is fixed, as in testWakeWhenIdle.
	setConfig(1, true)
	getppid(1)
	expectNoRecord(ch, idleWaitMs/4*time.Millisecond)
	receive(ch, 1, idleWaitMs*time.Millisecond)

	start := time.Now()
	rb.Stop()
	if d := time.Since(start); d > idleWaitMs/4*time.Millisecond {
		common.Error(fmt.Errorf("Stop took %v on a waiting reader", d))
	}
	expectClosed(ch)
	rb.Close()
}

// testConcurrentShared has two readers, of two rings, send on one channel
// at once. The sharer stops first and leaves the channel open for the
// owner, which stops last and closes it.
func testConcurrentShared() {
	const rounds, perCall = 20, 50
	ch := make(chan []byte, 64)
	owner := newReader(ch, true)
	sharer, err := module.InitBatchRingBuf("events2", ch, false)
	if err != nil {
		common.Error(err)
	}
	startPoll(owner)
	startPoll(sharer)

	var seqs []uint64
	total := 2 * rounds * perCall
	got := make(chan struct{})
	go func() {
		defer close(got)
		deadline := time.After(10 * time.Second)
		for len(seqs) < total {
			select {
			case b, ok := <-ch:
				if !ok {
					common.Error(fmt.Errorf("channel closed after %d of %d records", len(seqs), total))
				}
				seqs = append(seqs, check(b, 0, false))
			case <-deadline:
				common.Error(fmt.Errorf("got %d of %d records from two readers", len(seqs), total))
			}
		}
	}()
	for i := 0; i < rounds; i++ {
		for ring := uint32(0); ring < 2; ring++ {
			writeConfig(configMap, config{Tgid: uint32(os.Getpid()), Count: perCall, Ring2: ring})
			getppid(1)
		}
	}
	<-got
	checkNoOutputFails()
	// The BPF seq counter is shared by both rings: every value comes once.
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[i-1]+1 {
			common.Error(fmt.Errorf("seq %d follows %d: a record is missing or repeated", seqs[i], seqs[i-1]))
		}
	}

	sharer.Stop()
	trigger(2, 1)
	receive(ch, 2, time.Second) // the owner still delivers
	sharer.Close()
	owner.Stop()
	expectClosed(ch)
	owner.Close()
}

// testStopUnread checks that Stop returns while the poll goroutine is
// blocked sending to a channel nobody reads.
func testStopUnread() {
	ch := make(chan []byte)
	rb := newReader(ch, true)
	trigger(100, 1)
	startPoll(rb)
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
	drainRing() // what the stopped reader left in the ring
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
	startPoll(rb)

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

	// One wakeup right after falling asleep is not two close wakeups: the
	// reader stays asleep.
	trigger(1, 1)
	receive(ch, 1, idleWaitMs/4*time.Millisecond)
	if f := idleFlag(); f != 1 {
		common.Error(fmt.Errorf("one wakeup ended idle mode: flag %d", f))
	}

	// The reader really sleeps: a record that does not force a wakeup
	// waits for the idle timeout instead of the next poll period.
	// Only the upper bound is fixed: when the reader's wait started is not
	// known here, so the record may come before the full idle timeout.
	setConfig(1, true)
	getppid(1)
	expectNoRecord(ch, idleWaitMs/4*time.Millisecond)
	receive(ch, 1, idleWaitMs*time.Millisecond)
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

	// Stop wakes a reader that waits for its idle timeout, and clears the
	// flag.
	start := time.Now()
	rb.Stop()
	if d := time.Since(start); d > idleWaitMs/4*time.Millisecond {
		common.Error(fmt.Errorf("Stop took %v on a sleeping reader", d))
	}
	if f := idleFlag(); f != 0 {
		common.Error(fmt.Errorf("Stop left the idle flag at %d", f))
	}
}

// testLifecycle checks that Poll and WakeWhenIdle refuse the states where
// they would race, crash or send on a closed channel.
func testLifecycle() {
	ch := make(chan []byte, 16)
	rb := newReader(ch, true)
	startPoll(rb)
	if err := rb.Poll(pollMs); err == nil {
		common.Error(fmt.Errorf("Poll: no error while already polling"))
	}
	if err := rb.WakeWhenIdle(idleMap, 0, idleWaitMs); err == nil {
		common.Error(fmt.Errorf("WakeWhenIdle: no error after Poll"))
	}
	trigger(2, 1)
	receive(ch, 2, time.Second)
	rb.Stop()
	expectClosed(ch)

	// A new Poll would send on the closed channel and panic.
	if err := rb.Poll(pollMs); err == nil {
		common.Error(fmt.Errorf("Poll: no error after Stop closed the channel"))
	}
	trigger(2, 1)
	time.Sleep(5 * pollMs * time.Millisecond)

	rb.Close()

	// A reader that does not own its channel: only the Close check keeps
	// Poll from polling a freed ring.
	sharer := newReader(make(chan []byte, 16), false)
	sharer.Close()
	if err := sharer.Poll(pollMs); err == nil {
		common.Error(fmt.Errorf("Poll: no error on a closed reader"))
	}
	time.Sleep(5 * pollMs * time.Millisecond)
	sharer.Stop()
}

// testModuleCloseShared checks that Module.Close halts every batch reader
// before closing a channel: here the owner is registered first, and the
// other reader is blocked sending on their shared channel.
func testModuleCloseShared() {
	setConfig(0, false) // this module's program also runs on getppid
	m2, err := bpf.NewModuleFromFile("main.bpf.o")
	if err != nil {
		common.Error(err)
	}
	if err = m2.BPFLoadObject(); err != nil {
		common.Error(err)
	}
	prog, err := m2.GetProgram("trigger")
	if err != nil {
		common.Error(err)
	}
	if _, err = prog.AttachGeneric(); err != nil {
		common.Error(err)
	}
	cfg2, err := m2.GetMap("config")
	if err != nil {
		common.Error(err)
	}
	idle2, err := m2.GetMap(".data.idle")
	if err != nil {
		common.Error(err)
	}

	// The flag must belong to the reader's module, which keeps it mapped.
	other := newReader(make(chan []byte), true)
	if err := other.WakeWhenIdle(idle2, 0, idleWaitMs); err == nil {
		common.Error(fmt.Errorf("WakeWhenIdle: no error for a map of another module"))
	}
	other.Close()

	shared := make(chan []byte) // never read
	owner, err := m2.InitBatchRingBuf("events", shared, true)
	if err != nil {
		common.Error(err)
	}
	sharer, err := m2.InitBatchRingBuf("events2", shared, false)
	if err != nil {
		common.Error(err)
	}
	startPoll(owner)
	startPoll(sharer)
	writeConfig(cfg2, config{Tgid: uint32(os.Getpid()), Count: 10, Ring2: 1})
	getppid(1)
	time.Sleep(5 * pollMs * time.Millisecond) // sharer is now blocked sending

	done := make(chan struct{})
	go func() {
		m2.Close() // panics if the owner closes the channel first
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		common.Error(fmt.Errorf("Module.Close blocked"))
	}
	expectClosed(shared)

	// The module freed its maps: a reader of it must not touch idle2.
	if err := owner.WakeWhenIdle(idle2, 0, idleWaitMs); err == nil {
		common.Error(fmt.Errorf("WakeWhenIdle: no error after Module.Close"))
	}
	// A live reader given that freed map refuses it without reading it.
	live := newReader(make(chan []byte), true)
	if err := live.WakeWhenIdle(idle2, 0, idleWaitMs); err == nil {
		common.Error(fmt.Errorf("WakeWhenIdle: no error for a closed module's map"))
	}
	live.Close()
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
	startPoll(rb)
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

	// Drain the ring, so later readers of it start empty.
	for last := int64(-1); atomic.LoadInt64(&got) != last; {
		last = atomic.LoadInt64(&got)
		time.Sleep(5 * pollMs * time.Millisecond)
	}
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
	testWakeupProducers()
	testConcurrentShared()
	testStopUnread()
	testWakeWhenIdle()
	testBatchCap()
	testLifecycle()
	testModuleCloseShared()

	// Stop and Close in any order and any number of times; Module.Close
	// (deferred) closes the reader once more.
	rb := newReader(make(chan []byte), true)
	startPoll(rb)
	rb.Stop()
	rb.Stop()
	rb.Close()
	rb.Close()
	rb.Stop()
}
