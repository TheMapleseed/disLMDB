package dislmdb

/*
#include "dislmdb.h"
*/
import "C"

import (
	"runtime/cgo"
	"unsafe"
)

// dislmdb_go_scan_cb is invoked by C for every index-scan row. `user` is the
// cgo.Handle created in IndexScan (an opaque token, not a Go pointer).
//
//export dislmdb_go_scan_cb
func dislmdb_go_scan_cb(sk, pk, pv *C.MDB_val, user unsafe.Pointer) C.int {
	out, ok := cgo.Handle(uintptr(user)).Value().(*[]IndexEntry)
	if !ok || out == nil {
		return 1
	}
	*out = append(*out, IndexEntry{
		SecondaryKey: copyMDB(sk),
		PrimaryKey:   copyMDB(pk),
		PrimaryVal:   copyMDB(pv),
	})
	return 0
}
