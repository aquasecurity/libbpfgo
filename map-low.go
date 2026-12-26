package libbpfgo

/*
#cgo LDFLAGS: -lelf -lz
#include "libbpfgo.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

//
// BPFMapLow (low-level API)
//

// BPFMapLow provides a low-level interface to BPF maps.
// Its methods follow the BPFMap naming convention.
type BPFMapLow struct {
	fd   int
	info *BPFMapInfo
}

// BPFMapCreateOpts mirrors the C structure bpf_map_create_opts.
type BPFMapCreateOpts struct {
	BTFFD                 uint32
	BTFKeyTypeID          uint32
	BTFValueTypeID        uint32
	BTFVmlinuxValueTypeID uint32
	InnerMapFD            uint32
	MapFlags              uint32
	MapExtra              uint64
	NumaNode              uint32
	MapIfIndex            uint32
}

// CreateMap creates a new BPF map with the given parameters.
func CreateMap(mapType MapType, mapName string, keySize, valueSize, maxEntries int, opts *BPFMapCreateOpts) (*BPFMapLow, error) {
	mapNameC := C.CString(mapName)
	defer C.free(unsafe.Pointer(mapNameC))
	var optsC *C.struct_bpf_map_create_opts
	var errno error

	if opts != nil {
		optsC, errno = C.cgo_bpf_map_create_opts_new(
			C.uint(opts.BTFFD),
			C.uint(opts.BTFKeyTypeID),
			C.uint(opts.BTFValueTypeID),
			C.uint(opts.BTFVmlinuxValueTypeID),
			C.uint(opts.InnerMapFD),
			C.uint(opts.MapFlags),
			C.ulonglong(opts.MapExtra),
			C.uint(opts.NumaNode),
			C.uint(opts.MapIfIndex),
		)
		if optsC == nil {
			return nil, fmt.Errorf("failed to create bpf_map_create_opts: %w", errno)
		}
		defer C.cgo_bpf_map_create_opts_free(optsC)
	}

	fdC := C.bpf_map_create(uint32(mapType), mapNameC, C.uint(keySize), C.uint(valueSize), C.uint(maxEntries), optsC)
	if fdC < 0 {
		return nil, fmt.Errorf("could not create map %s: %w", mapName, syscall.Errno(-fdC))
	}

	info, errInfo := GetMapInfoByFD(int(fdC))
	if errInfo != nil {
		if errClose := syscall.Close(int(fdC)); errClose != nil {
			return nil, fmt.Errorf("could not create map %s: %w, %v", mapName, errInfo, errClose)
		}

		return nil, fmt.Errorf("could not create map %s: %w", mapName, errInfo)
	}

	return &BPFMapLow{
		fd:   int(fdC),
		info: info,
	}, nil
}

// GetMapByID returns a BPFMapLow instance for the map with the given ID.
func GetMapByID(id uint32) (*BPFMapLow, error) {
	fd, err := GetMapFDByID(id)
	if err != nil {
		return nil, err
	}

	info, err := GetMapInfoByFD(fd)
	if err != nil {
		return nil, err
	}

	return &BPFMapLow{
		fd:   fd,
		info: info,
	}, nil
}

// GetMapNextID retrieves the next available map ID after the given startID.
// It returns the next map ID and an error if one occurs during the operation.
func GetMapNextID(startId uint32) (uint32, error) {
	startIDC := C.uint(startId)
	retC := C.bpf_map_get_next_id(startIDC, &startIDC)
	if retC == 0 {
		return uint32(startIDC), nil
	}

	return uint32(startIDC), fmt.Errorf("failed to get next map id: %w", syscall.Errno(-retC))
}

// GetMapsIDsByName searches for maps with a specified name and collects their IDs.
// It starts the search from the given 'startId' and continues until no more matching maps are found.
// The function returns a slice of unsigned 32-bit integers representing the IDs of matching maps.
// If no maps with the provided 'name' are found, it returns an empty slice and no error.
// The 'startId' is modified and returned as the last processed map ID.
//
// Example Usage:
//
//	name := "myMap"          // The name of the map you want to find.
//	startId := uint32(0)     // The map ID to start the search from.
//
//	var mapIDs []uint32      // Initialize an empty slice to collect map IDs.
//	var err error            // Initialize an error variable.
//
//	// Retry mechanism in case of errors using the last processed 'startId'.
//	for {
//	    mapIDs, err = GetMapsIDsByName(name, startId)
//	    if err != nil {
//	        // Handle other errors, possibly with a retry mechanism.
//	        // You can use the 'startId' who contains the last processed map ID to continue the search.
//	    } else {
//	        // Successful search, use the 'mapIDs' slice containing the IDs of matching maps.
//	        // Update 'startId' to the last processed map ID to continue the search.
//	    }
//	}
func GetMapsIDsByName(name string, startId *uint32) ([]uint32, error) {
	var (
		bpfMapsIds []uint32
		err        error
	)

	for {
		*startId, err = GetMapNextID(*startId)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return bpfMapsIds, nil
			}

			return bpfMapsIds, err
		}

		bpfMapLow, err := GetMapByID(*startId)
		if err != nil {
			return bpfMapsIds, err
		}

		if err := syscall.Close(bpfMapLow.FileDescriptor()); err != nil {
			return bpfMapsIds, err
		}

		if bpfMapLow.Name() != name {
			continue
		}

		bpfMapsIds = append(bpfMapsIds, bpfMapLow.info.ID)
	}
}

//
// BPFMapLow Specs
//

func (m *BPFMapLow) FileDescriptor() int {
	return m.fd
}

func (m *BPFMapLow) ReuseFD(fd int) error {
	info, err := GetMapInfoByFD(fd)
	if err != nil {
		return fmt.Errorf("failed to reuse fd %d: %w", fd, err)
	}

	newFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("failed to reuse fd %d: %w", fd, err)
	}

	err = syscall.Dup3(fd, newFD, syscall.O_CLOEXEC)
	if err != nil {
		_ = syscall.Close(newFD)
		return fmt.Errorf("failed to reuse fd %d: %w", fd, err)
	}

	err = syscall.Close(m.FileDescriptor())
	if err != nil {
		_ = syscall.Close(newFD)
		return fmt.Errorf("failed to reuse fd %d: %w", fd, err)
	}

	m.fd = newFD
	m.info = info

	return nil
}

func (m *BPFMapLow) Name() string {
	return m.info.Name
}

func (m *BPFMapLow) Type() MapType {
	return MapType(m.info.Type)
}

func (m *BPFMapLow) MaxEntries() uint32 {
	return m.info.MaxEntries
}

// TODO: implement `bpf_map__map_flags`
// func (m *BPFMapLow) MapFlags() MapFlag {
// }

// TODO: implement `bpf_map__numa_node`
// func (m *BPFMapLow) NUMANode() uint32 {
// }

func (m *BPFMapLow) KeySize() int {
	return int(m.info.KeySize)
}

func (m *BPFMapLow) ValueSize() int {
	return int(m.info.ValueSize)
}

// TODO: implement `bpf_map__btf_key_type_id`
// func (m *BPFMapLow) BTFKeyTypeID() uint32 {
// }

// TODO: implement `bpf_map__btf_value_type_id`
// func (m *BPFMapLow) BTFValueTypeID() uint32 {
// }

// TODO: implement `bpf_map__ifindex`
// func (m *BPFMapLow) IfIndex() uint32 {
// }

// TODO: implement `bpf_map__map_extra`
// func (m *BPFMapLow) MapExtra() uint64 {
// }

//
// BPFMapLow Operations
//

func (m *BPFMapLow) GetValue(key unsafe.Pointer) ([]byte, error) {
	return m.GetValueFlags(key, MapFlagUpdateAny)
}

func (m *BPFMapLow) GetValueFlags(key unsafe.Pointer, flags MapFlag) ([]byte, error) {
	valueSize, err := CalcMapValueSize(m.ValueSize(), m.Type())
	if err != nil {
		return nil, fmt.Errorf("map %s %w", m.Name(), err)
	}

	value := make([]byte, valueSize)
	retC := C.bpf_map_lookup_elem_flags(
		C.int(m.FileDescriptor()),
		key,
		unsafe.Pointer(&value[0]),
		C.ulonglong(flags),
	)
	if retC < 0 {
		return nil, fmt.Errorf("failed to lookup value %v in map %s: %w", key, m.Name(), syscall.Errno(-retC))
	}

	return value, nil
}

func (m *BPFMapLow) LookupAndDeleteElem(
	key unsafe.Pointer,
	value unsafe.Pointer,
) error {
	retC := C.bpf_map_lookup_and_delete_elem(
		C.int(m.FileDescriptor()),
		key,
		value,
	)
	if retC < 0 {
		return fmt.Errorf("failed to lookup and delete value %v in map %s: %w", key, m.Name(), syscall.Errno(-retC))
	}

	return nil
}

func (m *BPFMapLow) LookupAndDeleteElemFlags(
	key unsafe.Pointer,
	value unsafe.Pointer,
	flags MapFlag,
) error {
	retC := C.bpf_map_lookup_and_delete_elem_flags(
		C.int(m.FileDescriptor()),
		key,
		value,
		C.ulonglong(flags),
	)
	if retC < 0 {
		return fmt.Errorf("failed to lookup and delete value %v in map %s: %w", key, m.Name(), syscall.Errno(-retC))
	}

	return nil
}

func (m *BPFMapLow) GetValueAndDeleteKey(key unsafe.Pointer) ([]byte, error) {
	valueSize, err := CalcMapValueSize(m.ValueSize(), m.Type())
	if err != nil {
		return nil, fmt.Errorf("map %s %w", m.Name(), err)
	}

	value := make([]byte, valueSize)
	err = m.LookupAndDeleteElem(
		key,
		unsafe.Pointer(&value[0]),
	)
	if err != nil {
		return nil, err
	}

	return value, nil
}

func (m *BPFMapLow) GetValueAndDeleteKeyFlags(key unsafe.Pointer, flags MapFlag) ([]byte, error) {
	valueSize, err := CalcMapValueSize(m.ValueSize(), m.Type())
	if err != nil {
		return nil, fmt.Errorf("map %s %w", m.Name(), err)
	}

	value := make([]byte, valueSize)
	err = m.LookupAndDeleteElemFlags(
		key,
		unsafe.Pointer(&value[0]),
		flags,
	)
	if err != nil {
		return nil, err
	}

	return value, nil
}

func (m *BPFMapLow) Update(key, value unsafe.Pointer) error {
	return m.UpdateValueFlags(key, value, MapFlagUpdateAny)
}

func (m *BPFMapLow) UpdateValueFlags(key, value unsafe.Pointer, flags MapFlag) error {
	retC := C.bpf_map_update_elem(
		C.int(m.FileDescriptor()),
		key,
		value,
		C.ulonglong(flags),
	)
	if retC < 0 {
		return fmt.Errorf("failed to update map %s: %w", m.Name(), syscall.Errno(-retC))
	}

	return nil
}

func (m *BPFMapLow) DeleteKey(key unsafe.Pointer) error {
	retC := C.bpf_map_delete_elem(C.int(m.FileDescriptor()), key)
	if retC < 0 {
		return fmt.Errorf("failed to delete key %d in map %s: %w", key, m.Name(), syscall.Errno(-retC))
	}

	return nil
}

func (m *BPFMapLow) GetNextKey(key unsafe.Pointer, nextKey unsafe.Pointer) error {
	retC := C.bpf_map_get_next_key(
		C.int(m.FileDescriptor()),
		key,
		nextKey,
	)
	if retC < 0 {
		return fmt.Errorf("failed to get next key in map %s: %w", m.Name(), syscall.Errno(-retC))
	}

	return nil
}

//
// BPFMapLow Batch Operations
//

// GetValueBatch gets the values with the given keys from the map.
// It returns the values and the number of read elements.
//
// On a hash, LRU hash, per-CPU hash, LRU per-CPU hash or hash-of-maps map, the
// kernel copies whole hash buckets, and a bucket can hold several elements. A
// call stops before the first bucket that does not fit in what is left of
// count, and returns what it copied. When the first non-empty bucket the call
// reaches holds more than count elements, the kernel returns ENOSPC:
// GetValueBatch returns an error that wraps syscall.ENOSPC, nothing is read,
// and nextKey holds the position of that bucket. Retry with a larger count and
// nextKey as startKey.
//
// The kernel spreads keys over the buckets with a hash seed it picks at random
// for each map, unless the map has BPF_F_ZERO_SEED. So ENOSPC can come and go
// between runs with the same keys and the same count. For example, a hash map
// with 4 entries has 4 buckets, and in about 1 of 64 such maps all 4 keys land
// in the same bucket, so reading them with a count of 3 fails.
//
// The kernel (v7.3) and libbpf (v1.8.0) code behind this:
//   - ENOSPC when the first bucket does not fit:
//     https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/hashtab.c#L1899-L1909
//   - the position written to nextKey and the count:
//     https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/hashtab.c#L2036-L2044
//   - the number of buckets and the hash seed:
//     https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/hashtab.c#L602
//     https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/hashtab.c#L626-L629
//   - the batch functions of the hash, per-CPU hash, LRU hash and LRU per-CPU
//     hash maps, and hash-of-maps using the hash map's:
//     https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/hashtab.c#L2052-L2119
//     https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/hashtab.c#L2781
//   - ENOSPC in the BPF_MAP_LOOKUP_BATCH documentation:
//     https://github.com/torvalds/linux/blob/v7.3/include/uapi/linux/bpf.h#L685-L687
//   - libbpf returns the kernel's errno and count unchanged:
//     https://github.com/libbpf/libbpf/blob/v1.8.0/src/bpf.c#L581-L607
func (m *BPFMapLow) GetValueBatch(keys, startKey, nextKey unsafe.Pointer, count uint32) ([][]byte, uint32, error) {
	valueSize, err := CalcMapValueSize(m.ValueSize(), m.Type())
	if err != nil {
		return nil, 0, fmt.Errorf("map %s %w", m.Name(), err)
	}

	var (
		values    = make([]byte, valueSize*int(count))
		valuesPtr = unsafe.Pointer(&values[0])
		countC    = C.uint(count)
	)

	optsC, errno := C.cgo_bpf_map_batch_opts_new(C.BPF_ANY, C.BPF_ANY)
	if optsC == nil {
		return nil, 0, fmt.Errorf("failed to create bpf_map_batch_opts: %w", errno)
	}
	defer C.cgo_bpf_map_batch_opts_free(optsC)

	// The batch APIs are a bit different in which they can return an error, but
	// depending on the errno code, it might mean a complete error (nothing was
	// done) or a partial success (some elements were processed).
	//
	// - On complete sucess, it will return 0, and errno won't be set.
	// - On partial sucess, it will return -1, and errno will be set to ENOENT.
	// - On error, it will return -1, and an errno different to ENOENT.
	retC := C.bpf_map_lookup_batch(
		C.int(m.FileDescriptor()),
		startKey,
		nextKey,
		keys,
		valuesPtr,
		&countC,
		optsC,
	)
	errno = syscall.Errno(-retC)
	// retC < 0 && errno == syscall.ENOENT indicates a partial read.
	if retC < 0 && (errno != syscall.ENOENT || countC == 0) {
		return nil, 0, fmt.Errorf("failed to batch get value %v in map %s: %w", keys, m.Name(), errno)
	}

	// Either some or all elements were read.
	return collectBatchValues(values, uint32(countC), valueSize), uint32(countC), nil
}

// GetValueAndDeleteBatch gets the values with the given keys from the map and
// deletes them.
// It returns the values and the number of deleted elements.
//
// On hash maps it fails with ENOSPC in the same cases as GetValueBatch, which
// explains them and how to retry. On ENOSPC nothing is deleted either: the
// kernel deletes elements only from the buckets it copies, and it checks for
// ENOSPC before it copies any:
// https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/hashtab.c#L1928-L1984
func (m *BPFMapLow) GetValueAndDeleteBatch(keys, startKey, nextKey unsafe.Pointer, count uint32) ([][]byte, uint32, error) {
	valueSize, err := CalcMapValueSize(m.ValueSize(), m.Type())
	if err != nil {
		return nil, 0, fmt.Errorf("map %s %w", m.Name(), err)
	}

	var (
		values    = make([]byte, valueSize*int(count))
		valuesPtr = unsafe.Pointer(&values[0])
		countC    = C.uint(count)
	)

	optsC, errno := C.cgo_bpf_map_batch_opts_new(C.BPF_ANY, C.BPF_ANY)
	if optsC == nil {
		return nil, 0, fmt.Errorf("failed to create bpf_map_batch_opts: %w", errno)
	}
	defer C.cgo_bpf_map_batch_opts_free(optsC)

	retC := C.bpf_map_lookup_and_delete_batch(
		C.int(m.FileDescriptor()),
		startKey,
		nextKey,
		keys,
		valuesPtr,
		&countC,
		optsC,
	)
	errno = syscall.Errno(-retC)
	// retC < 0 && errno == syscall.ENOENT indicates a partial read and delete.
	if retC < 0 && (errno != syscall.ENOENT || countC == 0) {
		return nil, 0, fmt.Errorf("failed to batch lookup and delete values %v in map %s: %w", keys, m.Name(), errno)
	}

	// Either some or all elements were read and deleted.
	return collectBatchValues(values, uint32(countC), valueSize), uint32(countC), nil
}

// UpdateBatch updates the elements with the given keys and values in the map.
// It returns the number of updated elements.
func (m *BPFMapLow) UpdateBatch(keys, values unsafe.Pointer, count uint32) (uint32, error) {
	countC := C.uint(count)

	optsC, errno := C.cgo_bpf_map_batch_opts_new(C.BPF_ANY, C.BPF_ANY)
	if optsC == nil {
		return 0, fmt.Errorf("failed to create bpf_map_batch_opts: %w", errno)
	}
	defer C.cgo_bpf_map_batch_opts_free(optsC)

	retC := C.bpf_map_update_batch(
		C.int(m.FileDescriptor()),
		keys,
		values,
		&countC,
		optsC,
	)
	errno = syscall.Errno(-retC)
	// retC < 0 && errno == syscall.E2BIG indicates a partial update.
	if retC < 0 && (errno != syscall.E2BIG || countC == 0) {
		return 0, fmt.Errorf("failed to batch update values %v in map %s: %w", keys, m.Name(), errno)
	}

	// Either some or all elements were updated.
	return uint32(countC), nil
}

// DeleteKeyBatch deletes the elements with the given keys from the map.
// It returns the number of deleted elements.
func (m *BPFMapLow) DeleteKeyBatch(keys unsafe.Pointer, count uint32) (uint32, error) {
	countC := C.uint(count)

	optsC, errno := C.cgo_bpf_map_batch_opts_new(C.BPF_ANY, C.BPF_ANY)
	if optsC == nil {
		return 0, fmt.Errorf("failed to create bpf_map_batch_opts: %w", errno)
	}
	defer C.cgo_bpf_map_batch_opts_free(optsC)

	retC := C.bpf_map_delete_batch(
		C.int(m.FileDescriptor()),
		keys,
		&countC,
		optsC,
	)
	errno = syscall.Errno(-retC)
	// retC < 0 && errno == syscall.ENOENT indicates a partial deletion.
	if retC < 0 && (errno != syscall.ENOENT || countC == 0) {
		return 0, fmt.Errorf("failed to batch delete keys %v in map %s: %w", keys, m.Name(), errno)
	}

	// Either some or all elements were deleted.
	return uint32(countC), nil
}

func collectBatchValues(values []byte, count uint32, valueSize int) [][]byte {
	var value []byte
	var collected [][]byte

	for i := 0; i < int(count*uint32(valueSize)); i += valueSize {
		value = values[i : i+valueSize]
		collected = append(collected, value)
	}

	return collected
}

//
// BPFMapLow Iterator
//

func (m *BPFMapLow) Iterator() *BPFMapIterator {
	return &BPFMapIterator{
		mapFD:   m.FileDescriptor(),
		keySize: m.KeySize(),
		prev:    nil,
		next:    nil,
	}
}
