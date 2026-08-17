package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

type currentUser struct {
	ID         uuid.UUID `json:"id"`
	Username   string    `json:"username"`
	Role       string    `json:"role"`
	MustChange bool      `json:"mustChangePassword"`
	Quota      int       `json:"domainQuota"`
}
type userKey struct{}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	var u currentUser
	var hash string
	var suspended bool
	err := a.db.QueryRow(r.Context(), `SELECT id,username,password_hash,role,must_change_password,domain_quota,suspended FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(input.Username)).Scan(&u.ID, &u.Username, &hash, &u.Role, &u.MustChange, &u.Quota, &suspended)
	if err != nil || suspended || !verifyPassword(hash, input.Password) {
		problem(w, 401, "invalid credentials")
		return
	}
	plain, hashed, err := randomToken(32)
	if err != nil {
		problem(w, 500, "session creation failed")
		return
	}
	expires := time.Now().Add(a.Config.SessionTTL)
	_, err = a.db.Exec(r.Context(), `INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,$3)`, hashed, u.ID, expires)
	if err != nil {
		problem(w, 500, "session creation failed")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "neon_session", Value: plain, Path: "/", HttpOnly: true, Secure: a.Config.CookieSecure, SameSite: http.SameSiteStrictMode, Expires: expires})
	a.audit(r.Context(), u.ID, "auth.login", u.Username, map[string]any{})
	writeJSON(w, 200, u)
}

func (a *App) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("neon_session")
		if err != nil {
			problem(w, 401, "authentication required")
			return
		}
		var u currentUser
		var suspended bool
		err = a.db.QueryRow(r.Context(), `SELECT u.id,u.username,u.role,u.must_change_password,u.domain_quota,u.suspended FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()`, tokenHash(c.Value)).Scan(&u.ID, &u.Username, &u.Role, &u.MustChange, &u.Quota, &suspended)
		if err != nil || suspended {
			problem(w, 401, "session expired")
			return
		}
		if u.MustChange && r.URL.Path != "/v1/auth/change-password" && r.URL.Path != "/v1/me" && r.URL.Path != "/v1/auth/logout" {
			problem(w, 428, "password change required")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
	})
}
func userFrom(ctx context.Context) currentUser { return ctx.Value(userKey{}).(currentUser) }
func (a *App) requireOwner(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if userFrom(r.Context()).Role != "owner" {
			problem(w, 403, "owner access required")
			return
		}
		next.ServeHTTP(w, r)
	})
}
func (a *App) me(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, userFrom(r.Context())) }
func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("neon_session"); err == nil {
		_, _ = a.db.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash=$1`, tokenHash(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: "neon_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.Config.CookieSecure, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(204)
}
func (a *App) changePassword(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Current string `json:"currentPassword"`
		New     string `json:"newPassword"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if len(input.New) < 12 {
		problem(w, 400, "new password must contain at least 12 characters")
		return
	}
	u := userFrom(r.Context())
	var old string
	if err := a.db.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id=$1`, u.ID).Scan(&old); err != nil || !verifyPassword(old, input.Current) {
		problem(w, 401, "current password is incorrect")
		return
	}
	hash, _ := hashPassword(input.New)
	_, err := a.db.Exec(r.Context(), `UPDATE users SET password_hash=$1,must_change_password=false WHERE id=$2`, hash, u.ID)
	if err != nil {
		problem(w, 500, "password update failed")
		return
	}
	a.audit(r.Context(), u.ID, "auth.password_changed", u.Username, map[string]any{})
	w.WriteHeader(204)
}

func generatePassword() string {
	raw := make([]byte, 18)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}
