package libbpfgo

/*
#include <stdlib.h>
#include "libbpfgo.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// BatchRingBuffer reads a BPF ring buffer in batches: libbpf's callback
// appends each record to one C block, and Go copies that block once per
// poll and sends sub-slices of it on the channel.
type BatchRingBuffer struct {
	rb          *C.struct_ring_buffer
	b           *C.struct_rb_batch
	ch          chan []byte
	closeOnStop bool
	stop        chan struct{}
	wg          sync.WaitGroup
	idle        *uint32 // in BPF global data; see WakeWhenIdle
	idleTimeout int
	lost        atomic.Uint64
}

// InitBatchRingBuf opens a batched reader for a ring buffer map. When
// closeOnStop is false the channel is left open on Stop, so it can be
// shared with another reader that owns it.
func (m *Module) InitBatchRingBuf(mapName string, ch chan []byte, closeOnStop bool) (*BatchRingBuffer, error) {
	bpfMap, err := m.GetMap(mapName)
	if err != nil {
		return nil, err
	}
	if ch == nil {
		return nil, errors.New("events channel can not be nil")
	}
	b := (*C.struct_rb_batch)(C.calloc(1, C.sizeof_struct_rb_batch))
	rbC, errno := C.cgo_init_ring_buf_batch(C.int(bpfMap.FileDescriptor()), b)
	if rbC == nil {
		C.free(unsafe.Pointer(b))
		return nil, fmt.Errorf("failed to initialize ring buffer: %w", errno)
	}
	r := &BatchRingBuffer{rb: rbC, b: b, ch: ch, closeOnStop: closeOnStop}
	m.batchRingBufs = append(m.batchRingBufs, r)
	return r, nil
}

// WakeWhenIdle stops the reader from polling an empty ring every timeout.
// When a poll finds no record, the reader sets a u32 flag in a loaded
// global data map (at offset bytes into its value) to 1 and waits for up
// to idleTimeoutMs instead. The BPF producers must read that flag and
// submit with BPF_RB_FORCE_WAKEUP while it is 1, so each record wakes the
// reader. Once two wakeups come less than a timeout apart, the reader
// clears the flag and returns to timed polls. A record
// whose producer read the flag just before it was set waits at most
// idleTimeoutMs. Call it before Poll.
func (r *BatchRingBuffer) WakeWhenIdle(flagMap *BPFMap, offset int, idleTimeoutMs int) error {
	var size C.size_t
	mem := C.cgo_bpf_map_mmaped(flagMap.bpfMap, &size)
	if mem == nil {
		return fmt.Errorf("map %s is not a loaded global data map", flagMap.Name())
	}
	if offset < 0 || offset%4 != 0 || uintptr(offset)+4 > uintptr(size) {
		return fmt.Errorf("offset %d is not an aligned u32 inside map %s", offset, flagMap.Name())
	}
	r.idle = (*uint32)(unsafe.Add(mem, offset))
	r.idleTimeout = idleTimeoutMs
	return nil
}

// Lost returns the number of records dropped because the reader could not
// allocate memory for them. Records the producers failed to submit (ring
// full) are not seen here: the BPF side must count those.
func (r *BatchRingBuffer) Lost() uint64 {
	return r.lost.Load()
}

// Poll starts reading; timeout is the epoll wait in milliseconds, which
// bounds the delivery delay of records submitted without a wakeup.
func (r *BatchRingBuffer) Poll(timeout int) {
	r.stop = make(chan struct{})
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.poll(timeout)
	}()
}

func (r *BatchRingBuffer) poll(timeout int) {
	sleeping := false
	var lastWake time.Time
	for {
		wait := timeout
		if sleeping {
			wait = r.idleTimeout
		}
		// An error (e.g. ENOMEM growing the batch) does not end reading:
		// records gathered before it are still delivered, and the next poll
		// retries after the timeout.
		ret := C.cgo_ring_buf_batch_poll(r.rb, C.int(wait), C.size_t(batchMaxRecords))
		if lost := uint64(r.b.lost); lost != 0 {
			r.b.lost = 0
			r.lost.Add(lost)
		}
		if r.idle != nil {
			next := sleeping
			switch {
			case ret < 0:
				next = false
			case !sleeping:
				// a poll that finds nothing means the ring went quiet
				next = ret == 0
			case ret > 0:
				// Woken by records: keep sleeping while wakeups come further
				// apart than a poll period, since one wakeup per record is
				// then cheaper than polling; closer ones mean polling is.
				now := time.Now()
				next = now.Sub(lastWake) >= time.Duration(timeout)*time.Millisecond
				lastWake = now
			}
			if next != sleeping {
				sleeping = next
				lastWake = time.Now()
				v := uint32(0)
				if sleeping {
					v = 1
				}
				// Sequentially consistent: the next epoll_wait's readiness
				// check sees every record committed before a producer could
				// read the flag.
				atomic.StoreUint32(r.idle, v)
			}
		}
		if r.b.len > 0 {
			blk := C.GoBytes(unsafe.Pointer(r.b.buf), C.int(r.b.len))
			r.b.len = 0
			for off := 0; off+4 <= len(blk); {
				sz := int(*(*uint32)(unsafe.Pointer(&blk[off]))) // native endian, as C wrote it
				start := off + 4
				off = start + sz
				select {
				case r.ch <- blk[start:off:off]:
				case <-r.stop:
					return
				}
			}
		}
		if ret < 0 {
			time.Sleep(time.Duration(timeout) * time.Millisecond)
		}
		select {
		case <-r.stop:
			return
		default:
		}
	}
}

// batchMaxRecords bounds one batch, so a ring that producers keep refilling
// still returns to Go to deliver records and check for Stop.
const batchMaxRecords = 4096

// Stop ends reading; records still in the kernel buffer are dropped.
func (r *BatchRingBuffer) Stop() {
	if r.stop == nil {
		return
	}
	close(r.stop)
	r.wg.Wait()
	if r.closeOnStop {
		close(r.ch)
	}
	r.stop = nil
}

func (r *BatchRingBuffer) Close() {
	if r.rb == nil {
		return
	}
	r.Stop()
	C.ring_buffer__free(r.rb)
	C.free(unsafe.Pointer(r.b.buf))
	C.free(unsafe.Pointer(r.b))
	r.rb = nil
}
