package app

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/cors"
)

//go:embed migrations.sql
var migrationSQL string

//go:embed panel/*
var panelFiles embed.FS

type App struct {
	Config Config
	db     *pgxpool.Pool
	log    *slog.Logger
	signer *signer
	hub    *tunnelHub
}

func New(ctx context.Context, logger *slog.Logger) (*App, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}
	db, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(ctx, migrationSQL); err != nil {
		db.Close()
		return nil, err
	}
	s, err := loadSigner(cfg.SigningKeyPath)
	if err != nil {
		db.Close()
		return nil, err
	}
	a := &App{Config: cfg, db: db, log: logger, signer: s, hub: newTunnelHub()}
	if err := a.seed(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return a, nil
}

func (a *App) Close() { a.db.Close() }

func (a *App) seed(ctx context.Context) error {
	suffixes := []string{"neon", "web", "site", "page", "dev", "app", "blog", "shop", "store", "game", "tech", "cloud", "home", "social", "chat", "wiki", "lab", "node", "network", "art", "music", "video", "space", "world", "zone", "link"}
	for _, suffix := range suffixes {
		_, err := a.db.Exec(ctx, `INSERT INTO suffixes(name,owner_only) VALUES($1,$2) ON CONFLICT DO NOTHING`, suffix, suffix == "neon")
		if err != nil {
			return err
		}
	}
	var exists bool
	if err := a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE role='owner')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if a.Config.OwnerPassword == "" {
			return errors.New("OWNER_INITIAL_PASSWORD is required for first boot")
		}
		hash, err := hashPassword(a.Config.OwnerPassword)
		if err != nil {
			return err
		}
		_, err = a.db.Exec(ctx, `INSERT INTO users(id,username,password_hash,role,must_change_password,domain_quota) VALUES(gen_random_uuid(),$1,$2,'owner',true,2147483647)`, a.Config.OwnerUsername, hash)
		if err != nil {
			return err
		}
	}
	var ownerID string
	if err := a.db.QueryRow(ctx, `SELECT id::text FROM users WHERE role='owner' LIMIT 1`).Scan(&ownerID); err != nil {
		return err
	}
	_, err := a.db.Exec(ctx, `INSERT INTO domains(id,user_id,hostname) VALUES(gen_random_uuid(),$1,'domains.neon') ON CONFLICT(hostname) DO NOTHING`, ownerID)
	if err != nil {
		return err
	}
	return nil
}

func (a *App) Routes() http.Handler {
	r := chi.NewRouter()
	r.Use(a.requestLog)
	r.Use(cors.New(cors.Options{AllowedOrigins: []string{a.Config.AllowedOrigin}, AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"}, AllowedHeaders: []string{"Content-Type", "X-CSRF-Token", "X-Neon-Host"}, AllowCredentials: true, MaxAge: 300}).Handler)
	r.Get("/healthz", a.health)
	r.Get("/v1/public-key", a.publicKey)
	r.Get("/v1/resolve/{hostname}", a.resolve)
	r.Post("/v1/auth/login", a.login)
	r.Post("/v1/tunnels/enroll", a.enrollTunnel)
	r.Get("/v1/tunnels/connect", a.connectTunnel)
	r.HandleFunc("/edge/{hostname}/*", a.edge)
	r.Group(func(api chi.Router) {
		api.Use(a.authenticate)
		api.Get("/v1/me", a.me)
		api.Post("/v1/auth/change-password", a.changePassword)
		api.Post("/v1/auth/logout", a.logout)
		api.Get("/v1/suffixes", a.listSuffixes)
		api.Get("/v1/domains", a.listDomains)
		api.Post("/v1/domains", a.createDomain)
		api.Delete("/v1/domains/{id}", a.deleteDomain)
		api.Get("/v1/domains/{id}/records", a.listRecords)
		api.Post("/v1/domains/{id}/records", a.createRecord)
		api.Delete("/v1/domains/{id}/records/{recordID}", a.deleteRecord)
		api.Post("/v1/tunnels/enrollment", a.createEnrollment)
		api.Get("/v1/tunnels", a.listTunnels)
		api.Delete("/v1/tunnels/{id}", a.revokeTunnel)
		api.Group(func(admin chi.Router) {
			admin.Use(a.requireOwner)
			admin.Get("/v1/admin/users", a.adminUsers)
			admin.Post("/v1/admin/users", a.adminCreateUser)
			admin.Post("/v1/admin/users/{id}/suspend", a.adminSuspendUser)
			admin.Post("/v1/admin/users/{id}/reset-password", a.adminResetPassword)
			admin.Get("/v1/admin/audit", a.adminAudit)
		})
	})
	panel, _ := fs.Sub(panelFiles, "panel")
	r.Handle("/*", spaHandler(http.FS(panel)))
	return r
}

func (a *App) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := a.db.Ping(ctx); err != nil {
		problem(w, 503, "database unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"status": "healthy", "service": "neon-network", "time": time.Now().UTC()})
}
func (a *App) publicKey(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]string{"algorithm": "Ed25519", "keyId": a.signer.KeyID, "publicKey": a.signer.Public})
}

func (a *App) requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		a.log.Info("request", "method", r.Method, "path", r.URL.Path, "duration_ms", time.Since(start).Milliseconds())
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func problem(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]any{"error": http.StatusText(status), "detail": detail, "status": status})
}
func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		problem(w, 400, "invalid JSON body")
		return false
	}
	return true
}

func spaHandler(files http.FileSystem) http.Handler {
	fileServer := http.FileServer(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(r.URL.Path, "/")
		if clean == "" {
			clean = "index.html"
		}
		if f, err := files.Open(clean); err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		r.URL.Path = "/"
		fileServer.ServeHTTP(w, r)
	})
}

func (a *App) audit(ctx context.Context, actor any, action, target string, details any) {
	raw, _ := json.Marshal(details)
	_, err := a.db.Exec(ctx, `INSERT INTO audit_log(actor_id,action,target,details) VALUES($1,$2,$3,$4)`, actor, action, target, raw)
	if err != nil {
		a.log.Error("audit write failed", "error", err)
	}
}
func normalizeHostname(input string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(input, ".")))
	if len(h) < 3 || len(h) > 253 {
		return "", fmt.Errorf("invalid hostname")
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("suffix required")
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("invalid character")
			}
		}
	}
	return h, nil
}
