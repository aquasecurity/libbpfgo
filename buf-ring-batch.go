package libbpfgo

/*
#include <stdlib.h>
#include "libbpfgo.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"syscall"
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
	chClosed    bool // closed by Stop; the reader cannot poll again
	polled      bool // polling started since the last Stop
	stop        chan struct{}
	wg          sync.WaitGroup
}

// InitBatchRingBuf opens a batched reader for a ring buffer map. With
// closeOnStop the reader owns the channel and Stop closes it. A channel
// shared with another reader must be owned by one of them only; a
// PerfBuffer or RingBuffer always closes its channel, so a batch reader
// sharing one with it must not close it.
func (m *Module) InitBatchRingBuf(mapName string, ch chan []byte, closeOnStop bool) (*BatchRingBuffer, error) {
	bpfMap, err := m.GetMap(mapName)
	if err != nil {
		return nil, err
	}
	if ch == nil {
		return nil, errors.New("events channel can not be nil")
	}
	b := (*C.struct_rb_batch)(C.calloc(1, C.sizeof_struct_rb_batch))
	if b == nil {
		return nil, fmt.Errorf("failed to initialize ring buffer: %w", syscall.ENOMEM)
	}
	rbC, errno := C.cgo_init_ring_buf_batch(C.int(bpfMap.FileDescriptor()), b)
	if rbC == nil {
		C.free(unsafe.Pointer(b))
		return nil, fmt.Errorf("failed to initialize ring buffer: %w", errno)
	}
	r := &BatchRingBuffer{rb: rbC, b: b, ch: ch, closeOnStop: closeOnStop}
	m.batchRingBufs = append(m.batchRingBufs, r)
	return r, nil
}

// Poll starts reading; timeout is the epoll wait in milliseconds, which
// bounds the delivery delay of records submitted without a wakeup (at most
// math.MaxInt32). It does nothing while the reader polls, after Close, or
// after Stop closed the channel.
//
// Each poll returns to Go after batchMaxRecords records or 64 MiB, so
// Stop takes effect while producers keep the ring full. Reservations the
// producers discard do not count: libbpf skips them without a callback,
// so a ring refilled with discards faster than it drains delays Stop.
func (r *BatchRingBuffer) Poll(timeout int) {
	if r.rb == nil || r.stop != nil || r.chClosed {
		return
	}
	if timeout > math.MaxInt32 {
		timeout = math.MaxInt32 // a C int: larger would wrap negative, an endless wait
	}
	C.cgo_ring_buf_batch_clear_wake(r.b) // left by an earlier Stop
	r.stop = make(chan struct{})
	r.polled = true
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.poll(timeout)
	}()
}

func (r *BatchRingBuffer) poll(timeout int) {
	for {
		wait := timeout
		if r.b.more != 0 {
			wait = 0 // the last batch stopped at a limit: records remain
		}
		// An error (e.g. ENOMEM growing the batch) does not end reading:
		// records gathered before it are still delivered, and the next poll
		// retries after the timeout.
		ret := C.cgo_ring_buf_batch_poll(r.rb, r.b, C.int(wait), C.size_t(batchMaxRecords))
		if r.b.len > 0 {
			// The C side keeps a block under 64 MiB plus one record, so its
			// length fits a C int, and pads each entry to 4 bytes, so every
			// size prefix is aligned.
			blk := C.GoBytes(unsafe.Pointer(r.b.buf), C.int(r.b.len))
			r.b.len = 0
			for off := 0; off+4 <= len(blk); {
				sz := int(*(*uint32)(unsafe.Pointer(&blk[off]))) // native endian, as C wrote it
				start := off + 4
				end := start + sz
				off = start + (sz+3)&^3
				select {
				case r.ch <- blk[start:end:end]:
				case <-r.stop:
					return
				}
			}
		}
		if ret < 0 {
			select {
			case <-r.stop:
				return
			case <-time.After(time.Duration(timeout) * time.Millisecond):
			}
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

// halt ends the poll goroutine, waking it if it waits, and leaves the
// channel open.
func (r *BatchRingBuffer) halt() {
	if r.stop == nil {
		return
	}
	close(r.stop)
	C.cgo_ring_buf_batch_wake(r.b)
	r.wg.Wait()
	r.stop = nil
}

// Stop ends reading, and closes the channel if the reader owns it. Records
// still in the kernel buffer, and those of the current batch not yet sent
// on the channel, are dropped.
func (r *BatchRingBuffer) Stop() {
	r.halt()
	if r.polled && r.closeOnStop && !r.chClosed {
		close(r.ch)
		r.chClosed = true
	}
	r.polled = false
}

// Close stops the reader, frees it, and closes the channel if the reader
// owns it, even if it never polled.
func (r *BatchRingBuffer) Close() {
	if r.rb == nil {
		return
	}
	r.Stop()
	if r.closeOnStop && !r.chClosed {
		close(r.ch)
		r.chClosed = true
	}
	C.cgo_free_ring_buf_batch(r.rb, r.b)
	r.rb = nil
	r.b = nil
	r.ch = nil // the module keeps its readers: free unread batches
}
