// Command exposure serves the Exposure stage-1 HTTP API.
package main

import (
	"log"
	"net/http"
	"os"
	"runtime/debug"
	"time"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		dir = "/data"
	}
	fitToQuota()
	// The container has 3 GiB: let the collector work harder well before that, rather than
	// let garbage grow the heap toward it.
	debug.SetMemoryLimit(2 << 30)
	store, doc, journal, err := openStore(dir)
	if err != nil {
		log.Fatalf("open data directory: %v", err)
	}
	srv, err := newServer(store, doc, journal)
	if err != nil {
		log.Fatalf("restore state: %v", err)
	}
	doc, journal = nil, nil
	debug.FreeOSMemory() // what the rebuild used and no longer needs
	httpServer := &http.Server{
		Addr:              ":" + port,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("exposure listening on :%s (data %s)", port, dir)
	log.Fatal(httpServer.ListenAndServe())
}
