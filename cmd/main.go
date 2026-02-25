package main

import (
    "fmt"
    "log"
    "net/http"
)

// in-memory storage for resets
var resetCount = 0

func main() {
    http.HandleFunc("/log-reset", logResetHandler)
    http.HandleFunc("/alerts", alertsHandler)

    fmt.Println("Forgotten Password Analyzer running on http://localhost:8080")
    log.Fatal(http.ListenAndServe(":8080", nil))
}

func logResetHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        w.WriteHeader(http.StatusMethodNotAllowed)
        w.Write([]byte("Only POST requests allowed"))
        return
    }

    resetCount++ // increment counter for each reset
    w.Write([]byte("Password reset logged"))
}

func alertsHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodGet {
        w.WriteHeader(http.StatusMethodNotAllowed)
        w.Write([]byte("Only GET requests allowed"))
        return
    }

    if resetCount > 3 {
        w.Write([]byte(fmt.Sprintf("Alert! %d resets detected", resetCount)))
    } else {
        w.Write([]byte("No alerts yet"))
    }
}