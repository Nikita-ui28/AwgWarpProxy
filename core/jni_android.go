//go:build android && cgo

package main

/*
#include <stdlib.h>
*/
import "C"

//export GoStartProxy
func GoStartProxy(config *C.char) *C.char {
	if config == nil {
		return C.CString("configuration is empty")
	}
	if err := StartProxy(C.GoString(config)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export GoStopProxy
func GoStopProxy() {
	StopProxy()
}
