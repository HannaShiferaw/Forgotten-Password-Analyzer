package config

import (
	"os"
	"strconv"
)

// Config holds everything the server needs, read from the environment
// so the same code can run with different limits without changing it.
type Config struct {
	Port           string
	LogFile        string
	BurstThreshold int // resets for one user or one IP inside the window
	BurstWindowMin int // window in minutes
	TotalThreshold int // resets from everyone inside one hour
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return fallback
	}
	return n
}

// Load reads the settings, with safe defaults when nothing is set.
func Load() Config {
	return Config{
		Port:           env("PORT", "8080"),
		LogFile:        env("LOG_FILE", "resets.json"),
		BurstThreshold: envInt("BURST_THRESHOLD", 5),
		BurstWindowMin: envInt("BURST_WINDOW_MINUTES", 10),
		TotalThreshold: envInt("TOTAL_THRESHOLD", 20),
	}
}
