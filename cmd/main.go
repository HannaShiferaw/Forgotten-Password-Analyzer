package main

import (
    "fmt"
    "log"
    "net/http"
)

// in-memory storage for password reset attempts
var resetCount = 0

func main() {
    // setup routes
    http.HandleFunc("/log-reset", logResetHandler)
    http.HandleFunc("/alerts", alertsHandler)

    // start server
    fmt.Println("Forgotten Password Analyzer running on http://localhost:8080")
    log.Fatal(http.ListenAndServe(":8080", nil))
}

// handle POST requests to log a password reset
func logResetHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        w.WriteHeader(http.StatusMethodNotAllowed)
        w.Write([]byte("Only POST requests are allowed"))
        return
    }

    // increment reset count (simulate logging)
    resetCount++

    // respond success
    w.Write([]byte("Password reset logged"))
}

// handle GET requests to show suspicious reset alerts
func alertsHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodGet {
        w.WriteHeader(http.StatusMethodNotAllowed)
        w.Write([]byte("Only GET requests are allowed"))
        return
    }

    // simple logic: if resets exceed 3, show alert
    if resetCount > 3 {
        w.Write([]byte(fmt.Sprintf("Alert! %d resets detected", resetCount)))
    } else {
        w.Write([]byte("No alerts yet"))
    }
}