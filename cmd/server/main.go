package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/axensystem/isitdown/api"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           api.NewHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	log.Printf("IsItDown API %s listening on :%s", api.Version, port)
	log.Fatal(server.ListenAndServe())
}
