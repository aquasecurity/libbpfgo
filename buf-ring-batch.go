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
	for {
		// An error (e.g. ENOMEM growing the batch) does not end reading:
		// records gathered before it are still delivered, and the next poll
		// retries after the timeout.
		ret := C.cgo_ring_buf_batch_poll(r.rb, C.int(timeout), C.size_t(batchMaxRecords))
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
