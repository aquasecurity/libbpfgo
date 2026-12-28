package main

/*
#cgo LDFLAGS: -Wl,--wrap=realloc
#include <stddef.h>

// The linker sends every realloc of the C code here, so testLost can fail the
// next one that grows a batch: its block starts at 64 KiB. One above
// MAX_BLOCK always fails: 4096 records of at most 2 KiB need far less, so only
// a batch that does not stop at its limit asks for it.
#define MAX_BLOCK (32 << 20)

void *__real_realloc(void *p, size_t size);

static int fail_block;

void *__wrap_realloc(void *p, size_t size)
{
    if (size > MAX_BLOCK)
        return NULL;
    if (size >= 65536 && __atomic_exchange_n(&fail_block, 0, __ATOMIC_SEQ_CST))
        return NULL;
    return __real_realloc(p, size);
}

static void fail_next_block(void)
{
    __atomic_store_n(&fail_block, 1, __ATOMIC_SEQ_CST);
}
*/
import "C"

import (
	"errors"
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

	// For what must come at all: long, as an emulated CPU can stall for
	// seconds (seen: 3.7 s for a 4 MiB copy in Go, on arm64 under QEMU).
	soon = 15 * time.Second
	// For what must come before a wait of idleWaitMs ends.
	prompt = idleWaitMs * 3 / 4 * time.Millisecond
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
	unreadMap *bpf.BPFMap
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
		common.Error(fmt.Errorf("bpf_ringbuf_output failed at least %d times", n))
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
	case <-time.After(soon):
		common.Error(fmt.Errorf("line %d: channel left open", line))
	}
}

// idleFlag reads the flag that the BPF programs read.
func idleFlag() uint32 {
	return idleWord(0)
}

// idleWord reads word i of the flag map from the kernel.
func idleWord(i int) uint32 {
	key := uint32(0)
	v, err := idleMap.GetValue(unsafe.Pointer(&key))
	if err != nil {
		common.Error(err)
	}
	return *(*uint32)(unsafe.Pointer(&v[4*i]))
}

func waitIdleWord(i int, want uint32) {
	_, _, line, _ := runtime.Caller(1)
	deadline := time.Now().Add(soon)
	for idleWord(i) != want {
		if time.Now().After(deadline) {
			common.Error(fmt.Errorf("line %d: idle flag %d stayed %d, want %d", line, i, idleWord(i), want))
		}
		time.Sleep(time.Millisecond)
	}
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

// receive reads n records in order, failing after timeout. It keeps some and
// checks them again at the end: later batches must leave them alone.
func receive(ch chan []byte, n int, timeout time.Duration) {
	_, _, line, _ := runtime.Caller(1)
	deadline := time.After(timeout)
	var next uint64
	kept := map[uint64][]byte{}
	for i := 0; i < n; i++ {
		select {
		case b, ok := <-ch:
			if !ok {
				common.Error(fmt.Errorf("line %d: channel closed after %d of %d records", line, i, n))
			}
			seq := check(b, next, i > 0)
			if i%64 == 0 {
				kept[seq] = b
			}
			next = seq + 1
		case <-deadline:
			common.Error(fmt.Errorf("line %d: got %d of %d records in %v", line, i, n, timeout))
		}
	}
	for seq, b := range kept {
		check(b, seq, true)
	}
}

func expectNoRecord(ch chan []byte, wait time.Duration) {
	select {
	case b := <-ch:
		common.Error(fmt.Errorf("unexpected record of %d bytes", len(b)))
	case <-time.After(wait):
	}
}

// checkHeld submits a record without a wakeup and checks that the waiting
// reader delivers it only when its wait of idleWaitMs ends. The record may
// rightly come early: a signal ends epoll_wait (EINTR), and after a wakeup
// the next epoll_wait looks at the ring once more before it sleeps. So let
// the reader fall asleep first, and fail only if every try comes early.
// Only the upper bound of the delivery is fixed: when the reader's wait
// started is not known here.
func checkHeld(ch chan []byte) {
	const tries = 3
	for i := 0; i < tries; i++ {
		time.Sleep(5 * pollMs * time.Millisecond)
		setConfig(1, true)
		getppid(1)
		select {
		case b, ok := <-ch:
			if !ok {
				common.Error(errors.New("channel closed while the reader waits"))
			}
			check(b, 0, false)
		case <-time.After(idleWaitMs / 4 * time.Millisecond):
			receive(ch, 1, idleWaitMs*time.Millisecond)
			return
		}
	}
	common.Error(fmt.Errorf("%d records without a wakeup all came early: the reader does not wait", tries))
}

// drainRing empties the events ring with a reader of its own, so records a
// test left behind do not reach the next test's reader.
func drainRing() {
	ch := make(chan []byte, 4096)
	rb := newReader(ch, true)
	startPoll(rb)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	deadline := time.After(2 * soon) // the ring may be full
	for drained := false; !drained; {
		select {
		case <-ch:
		case <-tick.C:
			drained = unread() == 0
		case <-deadline:
			common.Error(fmt.Errorf("the ring still holds %d bytes", unread()))
		}
	}
	rb.Close()
}

// unread returns the bytes in the events ring that no reader consumed yet.
// setConfig must have run.
func unread() uint64 {
	syscall.Getgid() // runs the query program
	key := uint32(0)
	v, err := unreadMap.GetValue(unsafe.Pointer(&key))
	if err != nil {
		common.Error(err)
	}
	return u64(v)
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
		common.Error(errors.New("InitBatchRingBuf: no error for a missing map"))
	}
	if _, err := module.InitBatchRingBuf("events", nil, true); err == nil {
		common.Error(errors.New("InitBatchRingBuf: no error for a nil channel"))
	}

	rb := newReader(make(chan []byte), true)
	defer rb.Close()
	if err := rb.WakeWhenIdle(configMap, 0, idleWaitMs); err == nil {
		common.Error(errors.New("WakeWhenIdle: no error for a map that is not global data"))
	}
	// One that can be mapped like global data is still the user's own.
	mmapable, err := module.GetMap("mmapable")
	if err != nil {
		common.Error(err)
	}
	if err := rb.WakeWhenIdle(mmapable, 0, idleWaitMs); err == nil {
		common.Error(errors.New("WakeWhenIdle: no error for an mmapable map that is not global data"))
	}
	ring, err := module.GetMap("events")
	if err != nil {
		common.Error(err)
	}
	if err := rb.WakeWhenIdle(ring, 0, idleWaitMs); err == nil {
		common.Error(errors.New("WakeWhenIdle: no error for a ring buffer map"))
	}
	rodata, err := module.GetMap(".rodata")
	if err != nil {
		common.Error(err)
	}
	if err := rb.WakeWhenIdle(rodata, 0, idleWaitMs); err == nil {
		common.Error(errors.New("WakeWhenIdle: no error for read-only .rodata"))
	}
	for _, off := range []int{-4, 2, 8} {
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
		common.Error(errors.New("WakeWhenIdle: no error on a closed reader"))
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
	receive(ch, 3, soon)

	if lost := rb.Lost(); lost != 0 {
		common.Error(fmt.Errorf("Lost() = %d, want 0", lost))
	}
	if err := rb.Err(); err != nil {
		common.Error(fmt.Errorf("Err() = %v, want nil", err))
	}

	rb.Stop()
	expectClosed(ch)
}

// testFullBatches checks that a batch cut short by its limit is followed by
// another poll at once: with no wakeups, a reader that waited in between
// would need a whole poll timeout per batch.
func testFullBatches() {
	const perCall, calls = 512, 20 // 10240 records: three batches
	ch := make(chan []byte, 64)
	rb := newReader(ch, true)
	defer rb.Close()
	// Submit after the ring joined the reader's epoll set: data that is there
	// before that ends every wait at once.
	trigger(perCall, calls)
	checkNoOutputFails()
	const waitMs = 2 * idleWaitMs
	if err := rb.Poll(waitMs); err != nil {
		common.Error(err)
	}
	receive(ch, 1, waitMs*time.Millisecond+soon) // after the first wait
	// A wait shows as a gap before the next batch. An emulated CPU can stall
	// there for as long, but hardly twice: a reader that waits does so after
	// both full batches.
	const maxGap = waitMs * 3 / 4 * time.Millisecond
	receive(ch, batchMax-1, soon)
	waits := 0
	for _, n := range []int{batchMax, perCall*calls - 2*batchMax} {
		start := time.Now()
		receive(ch, 1, waitMs*time.Millisecond+soon)
		if time.Since(start) > maxGap {
			waits++
		}
		receive(ch, n-1, soon)
	}
	if waits == 2 {
		common.Error(fmt.Errorf("over %v before each batch: the reader waited between full batches", maxGap))
	}
}

// testLost fails the allocation for one record, twice. Each time that record
// alone is lost and counted, and Err reports the failure until a poll
// succeeds.
func testLost() {
	const timeoutMs = 1000 // also the time Err stays set after a failure
	ch := make(chan []byte, 256)
	rb := newReader(ch, true)
	defer rb.Close()

	waitLost := func(want uint64) {
		deadline := time.Now().Add(4 * timeoutMs * time.Millisecond)
		for rb.Lost() < want {
			if time.Now().After(deadline) {
				common.Error(fmt.Errorf("Lost() stayed %d, want %d", rb.Lost(), want))
			}
			time.Sleep(time.Millisecond)
		}
		if err := rb.Err(); !errors.Is(err, syscall.ENOMEM) {
			common.Error(fmt.Errorf("Err() = %v after a failed allocation, want ENOMEM", err))
		}
	}
	next := func() uint64 {
		select {
		case b := <-ch:
			return check(b, 0, false)
		case <-time.After(4 * timeoutMs * time.Millisecond):
			common.Error(errors.New("a record that was not lost did not come"))
		}
		return 0
	}

	// The first record needs the first block.
	C.fail_next_block()
	trigger(3, 1)
	if err := rb.Poll(timeoutMs); err != nil {
		common.Error(err)
	}
	waitLost(1)
	last := next()
	if s := next(); s != last+1 {
		common.Error(fmt.Errorf("got seq %d after %d", s, last))
	}
	last++
	if err := rb.Err(); err != nil {
		common.Error(fmt.Errorf("Err() = %v after a good poll, want nil", err))
	}

	// About 200 KiB: a record in the middle needs a larger block.
	const burst = 200
	C.fail_next_block()
	trigger(burst, 1)
	waitLost(2)
	gaps := 0
	for i := 0; i < burst-1; i++ {
		s := next()
		switch s {
		case last + 1:
		case last + 2:
			gaps++
		default:
			common.Error(fmt.Errorf("got seq %d after %d", s, last))
		}
		last = s
	}
	if gaps != 1 {
		common.Error(fmt.Errorf("%d gaps in the records, want 1", gaps))
	}
	expectNoRecord(ch, 5*pollMs*time.Millisecond)
	if lost, err := rb.Lost(), rb.Err(); lost != 2 || err != nil {
		common.Error(fmt.Errorf("Lost() = %d, Err() = %v, want 2 and nil", lost, err))
	}
	checkNoOutputFails()
}

// testSharedChannel checks that a reader created with closeOnStop=false
// leaves the channel open, so a second reader can keep using it.
func testSharedChannel() {
	ch := make(chan []byte, 16)
	rb := newReader(ch, false)
	startPoll(rb)
	trigger(2, 1)
	receive(ch, 2, soon)
	rb.Close()

	select {
	case _, ok := <-ch:
		if !ok {
			common.Error(errors.New("channel closed by Stop without closeOnStop"))
		}
		common.Error(errors.New("unexpected record after Close"))
	default:
	}

	owner := newReader(ch, true)
	startPoll(owner)
	trigger(2, 1)
	receive(ch, 2, soon)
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
		receive(ch, 1, prompt)
	}

	checkHeld(ch)

	start := time.Now()
	rb.Stop()
	if d := time.Since(start); d > prompt {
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
	arrived := append([]uint64(nil), seqs...)
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[i-1]+1 {
			common.Error(fmt.Errorf("seq %d follows %d: a record is missing or repeated", seqs[i], seqs[i-1]))
		}
	}
	// The rings took turns, perCall records each, and each reader keeps the
	// order of its own ring.
	var last [2]uint64
	for _, s := range arrived {
		ring := (s - seqs[0]) / perCall % 2
		if last[ring] > s {
			common.Error(fmt.Errorf("ring %d: seq %d came after %d", ring, s, last[ring]))
		}
		last[ring] = s
	}

	sharer.Stop()
	trigger(2, 1)
	receive(ch, 2, soon) // the owner still delivers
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
	receive(ch, 1, soon)

	done := make(chan struct{})
	go func() {
		rb.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		common.Error(errors.New("Stop blocked with an unread channel"))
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

	waitIdleWord(0, 1)

	// One wakeup right after falling asleep is not two close wakeups: the
	// reader stays asleep.
	trigger(1, 1)
	receive(ch, 1, prompt)
	if f := idleFlag(); f != 1 {
		common.Error(fmt.Errorf("one wakeup ended idle mode: flag %d", f))
	}

	// The reader really sleeps: a record that does not force a wakeup
	// waits for the idle timeout instead of the next poll period.
	checkHeld(ch)
	waitIdleWord(0, 1)

	for i := 0; i < 3; i++ {
		// Wakeups further apart than a poll period keep the reader asleep.
		time.Sleep(5 * pollMs * time.Millisecond)
		start := time.Now()
		trigger(1, 1)
		receive(ch, 1, prompt)
		if d := time.Since(start); d > prompt {
			common.Error(fmt.Errorf("record took %v while the reader slept", d))
		}
		// The reader decides before it delivers the record.
		if f := idleFlag(); f != 1 {
			common.Error(fmt.Errorf("spaced wakeup %d ended idle mode: flag %d", i, f))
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
		common.Error(errors.New("idle flag not cleared by rapid wakeups"))
	}
	// Drain what the burst produced, then the reader goes idle again.
	for drained := false; !drained; {
		select {
		case <-ch:
		case <-time.After(5 * pollMs * time.Millisecond):
			drained = true
		}
	}
	waitIdleWord(0, 1)

	// Stop wakes a reader that waits for its idle timeout, and clears the
	// flag.
	start := time.Now()
	rb.Stop()
	if d := time.Since(start); d > prompt {
		common.Error(fmt.Errorf("Stop took %v on a sleeping reader", d))
	}
	if f := idleFlag(); f != 0 {
		common.Error(fmt.Errorf("Stop left the idle flag at %d", f))
	}
}

const (
	batchMax  = 4096 // batchMaxRecords in buf-ring-batch.go
	maxStrand = 4300 // MAX_STRAND in main.bpf.c
)

type strandConfig struct {
	First  uint32
	Refill uint32
}

func setStrand(cfg strandConfig) {
	m, err := module.GetMap("strand_config")
	if err != nil {
		common.Error(err)
	}
	key := uint32(0)
	if err := m.Update(unsafe.Pointer(&key), unsafe.Pointer(&cfg)); err != nil {
		common.Error(err)
	}
}

// testRecheckAfterIdle has records come without a wakeup after the poll that
// found the ring empty and before the reader sets the idle flag: the strand
// program submits them as that poll returns.
func testRecheckAfterIdle() {
	exe, err := os.Executable()
	if err != nil {
		common.Error(err)
	}
	offset, err := common.SymbolToOffset(exe, "cgo_ring_buf_batch_poll")
	if err != nil {
		common.Error(err)
	}
	prog, err := module.GetProgram("strand")
	if err != nil {
		common.Error(err)
	}
	link, err := prog.AttachURetprobe(-1, exe, offset)
	if err != nil {
		common.Error(err)
	}
	defer link.Destroy()
	setConfig(0, false) // sets the tgid strand looks for

	checkRecheckOne()
	// Two wakeups closer than the poll timeout end idle mode. A long one, so
	// that a real wakeup is close to the last batch on a slow CPU too; and one
	// that is over before the first batch is copied.
	checkRecheckBatches(idleWaitMs)
	for i := 0; i < 20; i++ {
		checkRecheckBatches(2)
	}
	checkRecheckFlood()
}

// checkRecheckOne strands one record. The reader must find it before it starts
// its idle wait. Each round restarts the same reader.
func checkRecheckOne() {
	ch := make(chan []byte, 16)
	rb := newReader(ch, false)
	defer rb.Close()
	if err := rb.WakeWhenIdle(idleMap, 0, idleWaitMs); err != nil {
		common.Error(err)
	}
	for i := 0; i < 3; i++ {
		setStrand(strandConfig{First: 1})
		startPoll(rb)
		receive(ch, 1, prompt)
		// The recheck found it, so the reader still goes to sleep.
		if f := idleFlag(); f != 1 {
			common.Error(fmt.Errorf("idle flag is %d after the recheck, want 1", f))
		}
		// Nor does it count as a wakeup: a real one right after it is the
		// first, not the second of two close ones.
		trigger(1, 1)
		receive(ch, 1, prompt)
		if f := idleFlag(); f != 1 {
			common.Error(fmt.Errorf("the recheck counted as a wakeup: flag %d", f))
		}
		rb.Stop()
	}
}

// checkRecheckBatches strands more records than one batch takes. Neither of
// the batches that bring them counts as a wakeup, with a poll timeout of
// timeoutMs.
func checkRecheckBatches(timeoutMs int) {
	ch := make(chan []byte, 64)
	rb := newReader(ch, true)
	defer rb.Close()
	if err := rb.WakeWhenIdle(idleMap, 0, 2*idleWaitMs); err != nil {
		common.Error(err)
	}
	setStrand(strandConfig{First: maxStrand})
	if err := rb.Poll(timeoutMs); err != nil {
		common.Error(err)
	}
	receive(ch, maxStrand, time.Duration(timeoutMs)*time.Millisecond+soon)
	checkNoOutputFails()
	trigger(1, 1)
	receive(ch, 1, soon)
	if f := idleFlag(); f != 1 {
		common.Error(fmt.Errorf("the second batch of a recheck counted as a wakeup: flag %d", f))
	}
}

// checkRecheckFlood has a flood start in the recheck: every batch is full, so
// each one continues the recheck. The reader must still leave idle mode, or
// the producers would force a wakeup per record as long as the flood lasts.
// The consumer is slow, so the batches come further apart than a poll period.
func checkRecheckFlood() {
	ch := make(chan []byte, 64)
	rb := newReader(ch, true)
	defer rb.Close()
	if err := rb.WakeWhenIdle(idleMap, 0, idleWaitMs); err != nil {
		common.Error(err)
	}
	// Each poll takes batchMax records and strand puts as many back.
	setStrand(strandConfig{First: maxStrand, Refill: batchMax})
	startPoll(rb)
	receive(ch, 1, soon) // the reader has set the flag

	var got int64
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for range ch { // closed by Stop
			if atomic.AddInt64(&got, 1)%(batchMax/4) == 0 {
				time.Sleep(pollMs / 2 * time.Millisecond) // two periods per batch
			}
		}
	}()
	waitIdleWord(0, 0)
	// The flag was cleared by the flood, not by its end.
	for n, end := atomic.LoadInt64(&got), time.Now().Add(soon); atomic.LoadInt64(&got) < n+2*batchMax; {
		if time.Now().After(end) {
			common.Error(fmt.Errorf("the flood ended: %d records", atomic.LoadInt64(&got)))
		}
		time.Sleep(time.Millisecond)
	}
	setStrand(strandConfig{})
	rb.Stop()
	<-drained
	checkNoOutputFails()
	drainRing()
}

// testRestart polls again with a reader that does not own its channel. It
// must deliver what came while it was stopped, and wait as before: a wakeup
// left by Stop would end every wait at once.
func testRestart() {
	ch := make(chan []byte, 16)
	rb := newReader(ch, false)
	startPoll(rb)
	trigger(2, 1)
	receive(ch, 2, soon)
	rb.Stop()

	trigger(3, 1)
	expectNoRecord(ch, 5*pollMs*time.Millisecond)
	if err := rb.Poll(idleWaitMs); err != nil {
		common.Error(err)
	}
	receive(ch, 3, 2*idleWaitMs*time.Millisecond)
	checkHeld(ch)
	rb.Close()
	checkNoOutputFails()
}

// testEdgeRecords reads empty records and skips discarded ones, between
// records of 8 bytes.
func testEdgeRecords() {
	const edgeCount = 32 // MAX_EDGE in main.bpf.c
	ch := make(chan []byte, edgeCount)
	rb := newReader(ch, true)
	defer rb.Close()
	setConfig(0, false)
	syscall.Getuid() // runs the edge program
	checkNoOutputFails()
	startPoll(rb)

	deadline := time.After(soon)
	for i := 0; i < edgeCount; i++ {
		if i%3 == 2 {
			continue // discarded
		}
		var b []byte
		select {
		case b = <-ch:
		case <-deadline:
			common.Error(fmt.Errorf("record %d did not come", i))
		}
		if i%3 == 1 {
			if b == nil || len(b) != 0 {
				common.Error(fmt.Errorf("record %d: got %v, want an empty record", i, b))
			}
			continue
		}
		if len(b) != 8 || u64(b) != uint64(i) {
			common.Error(fmt.Errorf("record %d: got % x", i, b))
		}
	}
	expectNoRecord(ch, 5*pollMs*time.Millisecond)
}

// testFlagOffset checks that the reader sets the word at the offset it was
// given, and no other.
func testFlagOffset() {
	rb := newReader(make(chan []byte), true)
	if err := rb.WakeWhenIdle(idleMap, 4, idleWaitMs); err != nil {
		common.Error(err)
	}
	startPoll(rb)
	waitIdleWord(1, 1)
	if f := idleWord(0); f != 0 {
		common.Error(fmt.Errorf("flag 0 is %d, but the reader was given flag 1", f))
	}
	rb.Close()
	if f := idleWord(1); f != 0 {
		common.Error(fmt.Errorf("Close left flag 1 at %d", f))
	}
}

// testReusedFlagMap checks that the flag reaches the kernel when the flag map
// was reused, by fd or from a pin: libbpf does not map such a map, and its
// initial value is a private copy that BPF programs never see.
func testReusedFlagMap() {
	checkReusedFlag(func(m2 *bpf.Module, idle2 *bpf.BPFMap) error {
		if err := idle2.ReuseFD(idleMap.FileDescriptor()); err != nil {
			return err
		}
		return m2.BPFLoadObject()
	})

	checkReusedFlag(func(m2 *bpf.Module, idle2 *bpf.BPFMap) error {
		pin := fmt.Sprintf("/sys/fs/bpf/libbpfgo-batch-idle-%d", os.Getpid())
		if err := idleMap.Pin(pin); err != nil {
			return err
		}
		err := idle2.SetPinPath(pin)
		if err == nil {
			err = m2.BPFLoadObject() // reuses the pinned map
		}
		// Only the load needs the pin. Remove it before any check can fail:
		// common.Error exits without running defers.
		if e := idleMap.Unpin(pin); err == nil {
			err = e
		}
		return err
	})
}

// checkReusedFlag has load load a second module whose flag map is the same
// kernel map as idleMap, and checks that its reader sets the flag there. The
// flag is 1 at first, as a reader that crashed leaves it: Poll must clear it,
// since a reader of a busy ring never sleeps and so never would.
func checkReusedFlag(load func(m2 *bpf.Module, idle2 *bpf.BPFMap) error) {
	m2, err := bpf.NewModuleFromFile("main.bpf.o")
	if err != nil {
		common.Error(err)
	}
	defer m2.Close()
	idle2, err := m2.GetMap(".data.idle")
	if err != nil {
		common.Error(err)
	}
	if err = load(m2, idle2); err != nil {
		common.Error(err)
	}
	rb, err := m2.InitBatchRingBuf("events", make(chan []byte, 16), false)
	if err != nil {
		common.Error(err)
	}
	// The second call replaces the first one's mapping.
	for i := 0; i < 2; i++ {
		if err := rb.WakeWhenIdle(idle2, 0, idleWaitMs); err != nil {
			common.Error(err)
		}
	}
	key, crashed := uint32(0), [2]uint32{1, 0}
	if err := idleMap.Update(unsafe.Pointer(&key), unsafe.Pointer(&crashed)); err != nil {
		common.Error(err)
	}
	// The ring stays empty, as m2's programs are not attached. The reader sets
	// the flag when its first poll ends: too late to be mistaken for the old
	// one, however slow the CPU.
	if err := rb.Poll(10 * 60 * 1000); err != nil {
		common.Error(err)
	}
	if f := idleFlag(); f != 0 {
		common.Error(fmt.Errorf("Poll left the flag of a crashed reader at %d", f))
	}
	rb.Stop()
	startPoll(rb)
	waitIdleWord(0, 1) // reads the kernel's map
	rb.Close()
	if f := idleFlag(); f != 0 {
		common.Error(fmt.Errorf("Close left the idle flag at %d", f))
	}
}

// testLifecycle checks that Poll and WakeWhenIdle refuse the states where
// they would race, crash or send on a closed channel.
func testLifecycle() {
	ch := make(chan []byte, 16)
	rb := newReader(ch, true)
	startPoll(rb)
	if err := rb.Poll(pollMs); err == nil {
		common.Error(errors.New("Poll: no error while already polling"))
	}
	if err := rb.WakeWhenIdle(idleMap, 0, idleWaitMs); err == nil {
		common.Error(errors.New("WakeWhenIdle: no error after Poll"))
	}
	trigger(2, 1)
	receive(ch, 2, soon)
	rb.Stop()
	expectClosed(ch)

	// A new Poll would send on the closed channel and panic.
	if err := rb.Poll(pollMs); err == nil {
		common.Error(errors.New("Poll: no error after Stop closed the channel"))
	}
	trigger(2, 1)
	time.Sleep(5 * pollMs * time.Millisecond)

	rb.Close()

	// A reader that does not own its channel: only the Close check keeps
	// Poll from polling a freed ring.
	sharer := newReader(make(chan []byte, 16), false)
	sharer.Close()
	if err := sharer.Poll(pollMs); err == nil {
		common.Error(errors.New("Poll: no error on a closed reader"))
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
		common.Error(errors.New("WakeWhenIdle: no error for a map of another module"))
	}
	other.Close()

	shared := make(chan []byte)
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
	// After this receive the sharer has nine records left to send on the
	// unbuffered channel, and nobody reads them.
	receive(shared, 1, soon)

	done := make(chan struct{})
	go func() {
		m2.Close() // panics if the owner closes the channel first
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		common.Error(errors.New("Module.Close blocked"))
	}
	expectClosed(shared)

	// The module freed its maps: a reader of it must not touch idle2.
	if err := owner.WakeWhenIdle(idle2, 0, idleWaitMs); err == nil {
		common.Error(errors.New("WakeWhenIdle: no error after Module.Close"))
	}
	// A live reader given that freed map refuses it without reading it.
	live := newReader(make(chan []byte), true)
	if err := live.WakeWhenIdle(idle2, 0, idleWaitMs); err == nil {
		common.Error(errors.New("WakeWhenIdle: no error for a closed module's map"))
	}
	live.Close()
}

// testBatchCap keeps the ring full from several threads, so the reader
// always finds new data. It must still return to Go once per batch and
// deliver while the producers run; a reader without the cap stays in
// libbpf and gathers records until they stop, or until its block would
// exceed MAX_BLOCK and it loses one.
func testBatchCap() {
	const producers, window = 3, 500 * time.Millisecond
	const firstBatch = 10 * time.Second // takes seconds on an emulated CPU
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
	start := time.Now()
	time.Sleep(window)
	for atomic.LoadInt64(&got) == 0 && time.Since(start) < firstBatch {
		time.Sleep(time.Millisecond)
	}
	during := atomic.LoadInt64(&got)
	close(stop)
	wg.Wait()

	rb.Stop()
	<-counted
	drainRing() // later readers of the ring start empty
	// The producers filled the ring on purpose; seq is shared by their
	// threads, so order is not checked here.
	resetOutputFails()
	if during == 0 {
		common.Error(fmt.Errorf("no record in %v while %d threads kept the ring full: the reader did not return to Go per batch", firstBatch, producers))
	}
	if lost := rb.Lost(); lost != 0 {
		common.Error(fmt.Errorf("lost %d records: a batch grew past its limit", lost))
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
	if unreadMap, err = module.GetMap("unread"); err != nil {
		common.Error(err)
	}
	for _, name := range []string{"trigger", "edge", "query"} {
		prog, err := module.GetProgram(name)
		if err != nil {
			common.Error(err)
		}
		if _, err = prog.AttachGeneric(); err != nil {
			common.Error(err)
		}
	}

	testInitErrors()
	testLargeBurst()
	testFullBatches()
	testLost()
	testSharedChannel()
	testWakeupProducers()
	testConcurrentShared()
	testStopUnread()
	testWakeWhenIdle()
	testRecheckAfterIdle()
	testRestart()
	testEdgeRecords()
	testFlagOffset()
	testReusedFlagMap()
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
