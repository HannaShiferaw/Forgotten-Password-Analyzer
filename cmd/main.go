package main

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"forgotten-password-analyzer/internal/config"
	"forgotten-password-analyzer/internal/handlers"
	"forgotten-password-analyzer/internal/store"
)

func main() {
	cfg := config.Load()

	s, err := store.New(cfg.LogFile)
	if err != nil {
		log.Fatalf("could not open the log file: %v", err)
	}

	h := &handlers.Handler{Store: s, Cfg: cfg}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", h.Health)
	mux.HandleFunc("/log-reset", h.LogReset)
	mux.HandleFunc("/alerts", h.Alerts)
	mux.HandleFunc("/report", h.Report)
	mux.HandleFunc("/attempts", h.Attempts)

	server := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	fmt.Printf("Forgotten Password Analyzer running on http://localhost:%s\n", cfg.Port)
	log.Fatal(server.ListenAndServe())
}
