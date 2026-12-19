package main

import (
	"io"
	"os"
	"runtime/pprof"
)

func writeHeap(w io.Writer) { pprof.WriteHeapProfile(w) }

func profileCPU(path string) func() {
	f, err := os.Create(path)
	if err != nil {
		return func() {}
	}
	pprof.StartCPUProfile(f)
	return func() { pprof.StopCPUProfile(); f.Close() }
}
