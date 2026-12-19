// Command exposure serves the Exposure stage-1 HTTP API.
package main

import (
	"log"
	"net/http"
	"os"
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
	store, doc, journal, err := openStore(dir)
	if err != nil {
		log.Fatalf("open data directory: %v", err)
	}
	srv, err := newServer(store, doc, journal)
	if err != nil {
		log.Fatalf("restore state: %v", err)
	}
	httpServer := &http.Server{
		Addr:              ":" + port,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("exposure listening on :%s (data %s)", port, dir)
	log.Fatal(httpServer.ListenAndServe())
}
