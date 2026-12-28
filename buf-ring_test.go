package libbpfgo

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Stop must skip a slot which no longer holds a channel instead of panicking.
func TestRingBufferStopUnregisteredSlot(t *testing.T) {
	eventsChan := make(chan []byte)
	slot := eventChannels.put(eventsChan)
	require.NotEqual(t, -1, slot)
	defer eventChannels.remove(uint(slot))

	removedSlot := eventChannels.put(make(chan []byte))
	require.NotEqual(t, -1, removedSlot)
	eventChannels.remove(uint(removedSlot))

	rb := &RingBuffer{
		slots: []uint{uint(removedSlot), uint(slot)},
		stop:  make(chan struct{}),
	}
	require.NotPanics(t, rb.Stop)

	_, open := <-eventsChan
	assert.False(t, open, "events channel should be closed")
}

// A nil ctx stands for slot 0, which is empty as no buffer is registered.
func TestCallbacksUnregisteredSlot(t *testing.T) {
	require.Nil(t, eventChannels.get(0))

	assert.NotPanics(t, func() { perfCallback(nil, 0, nil, 0) })
	assert.NotPanics(t, func() { perfLostCallback(nil, 0, 1) })
	assert.NotPanics(t, func() { assert.Zero(t, ringbufferCallback(nil, nil, 0)) })
}
