package app

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func (a *App) adminUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(r.Context(), `SELECT id,username,role,must_change_password,suspended,domain_quota,created_at FROM users ORDER BY created_at`)
	if err != nil {
		problem(w, 500, "query failed")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id uuid.UUID
		var username, role string
		var must, suspended bool
		var quota int
		var created time.Time
		_ = rows.Scan(&id, &username, &role, &must, &suspended, &quota, &created)
		out = append(out, map[string]any{"id": id, "username": username, "role": role, "mustChangePassword": must, "suspended": suspended, "domainQuota": quota, "createdAt": created})
	}
	writeJSON(w, 200, out)
}
func (a *App) adminCreateUser(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Username          string `json:"username"`
		TemporaryPassword string `json:"temporaryPassword"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Username = strings.ToLower(strings.TrimSpace(input.Username))
	if len(input.Username) < 3 {
		problem(w, 400, "username is too short")
		return
	}
	generated := false
	if input.TemporaryPassword == "" {
		input.TemporaryPassword = generatePassword()
		generated = true
	}
	if len(input.TemporaryPassword) < 12 {
		problem(w, 400, "temporary password must contain at least 12 characters")
		return
	}
	hash, _ := hashPassword(input.TemporaryPassword)
	id := uuid.New()
	_, err := a.db.Exec(r.Context(), `INSERT INTO users(id,username,password_hash,role,must_change_password,domain_quota) VALUES($1,$2,$3,'user',true,3)`, id, input.Username, hash)
	if err != nil {
		problem(w, 409, "username already exists")
		return
	}
	u := userFrom(r.Context())
	a.audit(r.Context(), u.ID, "user.created", id.String(), map[string]any{"username": input.Username})
	response := map[string]any{"id": id, "username": input.Username, "mustChangePassword": true}
	if generated {
		response["temporaryPassword"] = input.TemporaryPassword
	}
	writeJSON(w, 201, response)
}
func (a *App) adminSuspendUser(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		problem(w, 400, "invalid user id")
		return
	}
	var input struct {
		Suspended bool `json:"suspended"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	tag, err := a.db.Exec(r.Context(), `UPDATE users SET suspended=$1 WHERE id=$2 AND role<>'owner'`, input.Suspended, id)
	if err != nil || tag.RowsAffected() != 1 {
		problem(w, 404, "user not found")
		return
	}
	u := userFrom(r.Context())
	a.audit(r.Context(), u.ID, "user.suspended", id.String(), map[string]any{"suspended": input.Suspended})
	w.WriteHeader(204)
}
func (a *App) adminResetPassword(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		problem(w, 400, "invalid user id")
		return
	}
	var input struct {
		TemporaryPassword string `json:"temporaryPassword"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	generated := false
	if input.TemporaryPassword == "" {
		input.TemporaryPassword = generatePassword()
		generated = true
	}
	if len(input.TemporaryPassword) < 12 {
		problem(w, 400, "password is too short")
		return
	}
	hash, _ := hashPassword(input.TemporaryPassword)
	tag, err := a.db.Exec(r.Context(), `UPDATE users SET password_hash=$1,must_change_password=true WHERE id=$2`, hash, id)
	if err != nil || tag.RowsAffected() != 1 {
		problem(w, 404, "user not found")
		return
	}
	_, _ = a.db.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1`, id)
	response := map[string]any{"mustChangePassword": true}
	if generated {
		response["temporaryPassword"] = input.TemporaryPassword
	}
	writeJSON(w, 200, response)
}
func (a *App) adminAudit(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(r.Context(), `SELECT id,actor_id,action,target,details,created_at FROM audit_log ORDER BY created_at DESC LIMIT 250`)
	if err != nil {
		problem(w, 500, "query failed")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var actor *uuid.UUID
		var action, target string
		var details []byte
		var created time.Time
		_ = rows.Scan(&id, &actor, &action, &target, &details, &created)
		out = append(out, map[string]any{"id": id, "actorId": actor, "action": action, "target": target, "details": string(details), "createdAt": created})
	}
	writeJSON(w, 200, out)
}
