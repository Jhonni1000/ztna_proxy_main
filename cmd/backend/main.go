package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	addr := ":9000"
	if value := os.Getenv("LISTEN_ADDRESS"); value != "" {
		addr = value
	}
	http.HandleFunc("/health", func(writer http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(writer, "backend healthy")
	})
	http.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		fmt.Fprintf(writer, "protected backend reached: %s %s\n", request.Method, request.URL.Path)
	})
	log.Printf("backend listening on %s", addr)
	server := &http.Server{
		Addr:              addr,
		Handler:           http.DefaultServeMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
