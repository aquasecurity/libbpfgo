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
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// BatchRingBuffer reads a BPF ring buffer in batches: libbpf's callback
// appends each record to one C block, and Go copies that block once per
// poll and sends sub-slices of it on the channel. The records of a batch
// share that one allocation, so keeping any record keeps the whole batch
// in memory: copy the records you keep for long.
//
// Lost and Err may be called at any time. The other methods are not safe for
// concurrent use, with each other or with Module.Close: a caller that stops
// the reader from several goroutines must serialize those calls.
type BatchRingBuffer struct {
	lost        uint64 // atomic; first for 64-bit alignment on 32-bit platforms
	rb          *C.struct_ring_buffer
	b           *C.struct_rb_batch
	ch          chan []byte
	closeOnStop bool
	chClosed    bool // closed by Stop; the reader cannot poll again
	polled      bool // polling started since the last Stop
	stop        chan struct{}
	wg          sync.WaitGroup
	pollErrno   int32 // atomic; errno of the last poll, 0 if it succeeded
}

// InitBatchRingBuf opens a batched reader for a ring buffer map. With
// closeOnStop the reader owns the channel and Stop closes it. A channel
// shared with another reader must be owned by one of them only, and the
// owner must be stopped last, after every reader sending on the channel
// (Module.Close does that for its own readers); a PerfBuffer or RingBuffer
// always closes its channel, so a batch reader sharing one with it must
// not close it.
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

// Lost returns the number of records dropped because the reader could not
// allocate memory for them. Records the producers failed to submit (ring
// full) are not seen here: the BPF side must count those.
func (r *BatchRingBuffer) Lost() uint64 {
	return atomic.LoadUint64(&r.lost)
}

// Err returns the error of the reader's last poll, or nil once a poll
// succeeds. A failed poll does not end reading: the reader retries after
// the poll timeout, so an error that persists here means it reads nothing.
func (r *BatchRingBuffer) Err() error {
	if errno := atomic.LoadInt32(&r.pollErrno); errno != 0 {
		return fmt.Errorf("failed to poll ring buffer: %w", syscall.Errno(errno))
	}
	return nil
}

// Poll starts reading; timeout is the epoll wait in milliseconds, which
// bounds the delivery delay of records submitted without a wakeup. It must
// be from 1 to math.MaxInt32: 0 would spin, and a negative wait never ends
// while producers submit without a wakeup. Poll refuses to start while the
// reader polls, after Close, or after Stop closed the channel.
//
// Each poll returns to Go after batchMaxRecords records or 64 MiB, so
// Stop takes effect while producers keep the ring full. Reservations the
// producers discard do not count: libbpf skips them without a callback,
// so a ring refilled with discards faster than it drains delays Stop.
func (r *BatchRingBuffer) Poll(timeout int) error {
	switch {
	case timeout < 1 || timeout > math.MaxInt32:
		return fmt.Errorf("poll timeout %d ms is not a positive C int", timeout)
	case r.rb == nil:
		return errors.New("Poll on a closed reader")
	case r.stop != nil:
		return errors.New("Poll on a reader that already polls")
	case r.chClosed:
		return errors.New("Poll after Stop closed the channel")
	}
	C.cgo_ring_buf_batch_clear_wake(r.b) // left by an earlier Stop
	atomic.StoreInt32(&r.pollErrno, 0)
	r.stop = make(chan struct{})
	r.polled = true
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.poll(timeout)
	}()
	return nil
}

func (r *BatchRingBuffer) poll(timeout int) {
	period := time.Duration(timeout) * time.Millisecond
	for {
		wait := timeout
		if r.b.more != 0 {
			wait = 0 // the last batch stopped at a limit: records remain
		}
		// An error ends this poll but not reading. With ENOMEM growing the
		// batch, the record that failed is lost (counted by Lost) and those
		// gathered before it are still delivered; an epoll error gathers
		// nothing. Either way the next poll comes after the timeout, and Err
		// reports the error until a poll succeeds.
		ret := C.cgo_ring_buf_batch_poll(r.rb, r.b, C.int(wait), C.size_t(batchMaxRecords))
		errno := int32(0)
		if ret < 0 {
			errno = int32(-ret)
		}
		atomic.StoreInt32(&r.pollErrno, errno)
		if lost := uint64(r.b.lost); lost != 0 {
			r.b.lost = 0
			atomic.AddUint64(&r.lost, lost)
		}
		if r.b.len > 0 {
			// The C side keeps a block under 64 MiB plus one record, so its
			// length fits a C int. Each entry is an 8-byte header and the
			// record padded to 8 bytes, so the block length is a multiple
			// of 8, which Go allocates 8-byte aligned: every record starts
			// 8-byte aligned, as it does in the ring.
			blk := C.GoBytes(unsafe.Pointer(r.b.buf), C.int(r.b.len))
			r.b.len = 0
			for off := 0; off+batchHdrSize <= len(blk); {
				sz := int(*(*uint32)(unsafe.Pointer(&blk[off]))) // native endian, as C wrote it
				start := off + batchHdrSize
				end := start + sz
				off = start + (sz+7)&^7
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
			case <-time.After(period):
			}
		}
		select {
		case <-r.stop:
			return
		default:
		}
	}
}

// batchHdrSize is the header before each record in a batch: [u32 size][u32 0].
const batchHdrSize = C.RB_BATCH_HDR_SZ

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
