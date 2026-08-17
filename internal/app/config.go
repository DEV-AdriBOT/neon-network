package app

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr      string
	DatabaseURL     string
	PublicBaseURL   string
	SigningKeyPath  string
	OwnerUsername   string
	OwnerPassword   string
	CookieSecure    bool
	SessionTTL      time.Duration
	ResolverTTL     time.Duration
	MaxRequestBytes int64
	AllowedOrigin   string
}

func loadConfig() (Config, error) {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		passwordFile := os.Getenv("DB_PASSWORD_FILE")
		if passwordFile != "" {
			password, err := os.ReadFile(passwordFile)
			if err != nil {
				return Config{}, fmt.Errorf("read database password: %w", err)
			}
			databaseURL = "postgres://neon:" + strings.TrimSpace(string(password)) + "@db:5432/neon?sslmode=disable"
		}
	}
	cfg := Config{
		ListenAddr:      env("LISTEN_ADDR", ":8080"),
		DatabaseURL:     databaseURL,
		PublicBaseURL:   env("PUBLIC_BASE_URL", "https://network.neon-dev.space"),
		SigningKeyPath:  env("SIGNING_KEY_PATH", "/data/resolver.key"),
		OwnerUsername:   env("OWNER_USERNAME", "neon"),
		OwnerPassword:   os.Getenv("OWNER_INITIAL_PASSWORD"),
		CookieSecure:    envBool("COOKIE_SECURE", true),
		SessionTTL:      7 * 24 * time.Hour,
		ResolverTTL:     60 * time.Second,
		MaxRequestBytes: 32 << 20,
		AllowedOrigin:   env("ALLOWED_ORIGIN", "neon://domains.neon"),
	}
	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}
	return cfg, nil
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}
