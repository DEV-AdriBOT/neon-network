package app

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type domain struct {
	ID        uuid.UUID `json:"id"`
	Hostname  string    `json:"hostname"`
	Suspended bool      `json:"suspended"`
	Created   time.Time `json:"createdAt"`
}
type record struct {
	ID       uuid.UUID `json:"id"`
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Value    string    `json:"value"`
	Port     *int      `json:"port,omitempty"`
	Priority *int      `json:"priority,omitempty"`
	TTL      int       `json:"ttl"`
}

func (a *App) listSuffixes(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(r.Context(), `SELECT name,owner_only FROM suffixes WHERE enabled ORDER BY owner_only DESC,name`)
	if err != nil {
		problem(w, 500, "query failed")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var n string
		var o bool
		_ = rows.Scan(&n, &o)
		out = append(out, map[string]any{"name": n, "ownerOnly": o})
	}
	writeJSON(w, 200, out)
}
func (a *App) listDomains(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	rows, err := a.db.Query(r.Context(), `SELECT id,hostname,suspended,created_at FROM domains WHERE user_id=$1 AND deleted_at IS NULL ORDER BY hostname`, u.ID)
	if err != nil {
		problem(w, 500, "query failed")
		return
	}
	defer rows.Close()
	out := []domain{}
	for rows.Next() {
		var d domain
		_ = rows.Scan(&d.ID, &d.Hostname, &d.Suspended, &d.Created)
		out = append(out, d)
	}
	writeJSON(w, 200, out)
}
func (a *App) createDomain(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Hostname string `json:"hostname"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	hostname, err := normalizeHostname(input.Hostname)
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	u := userFrom(r.Context())
	suffix := hostname[strings.LastIndex(hostname, ".")+1:]
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		problem(w, 500, "transaction failed")
		return
	}
	defer tx.Rollback(r.Context())
	var ownerOnly, enabled bool
	if err = tx.QueryRow(r.Context(), `SELECT owner_only,enabled FROM suffixes WHERE name=$1`, suffix).Scan(&ownerOnly, &enabled); err != nil || !enabled {
		problem(w, 400, "suffix is not available")
		return
	}
	if ownerOnly && u.Role != "owner" {
		problem(w, 403, "this suffix is reserved for owner")
		return
	}
	if u.Role != "owner" {
		var count int
		_ = tx.QueryRow(r.Context(), `SELECT count(*) FROM domains WHERE user_id=$1 AND deleted_at IS NULL`, u.ID).Scan(&count)
		if count >= u.Quota {
			problem(w, 409, "domain quota reached")
			return
		}
	}
	d := domain{ID: uuid.New(), Hostname: hostname}
	err = tx.QueryRow(r.Context(), `INSERT INTO domains(id,user_id,hostname) VALUES($1,$2,$3) RETURNING suspended,created_at`, d.ID, u.ID, d.Hostname).Scan(&d.Suspended, &d.Created)
	if err != nil {
		problem(w, 409, "domain is already registered")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		problem(w, 500, "registration failed")
		return
	}
	a.audit(r.Context(), u.ID, "domain.created", d.Hostname, map[string]any{})
	writeJSON(w, 201, d)
}
func (a *App) deleteDomain(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		problem(w, 400, "invalid domain id")
		return
	}
	tag, err := a.db.Exec(r.Context(), `UPDATE domains SET deleted_at=now(),hostname=hostname||'.deleted.'||id::text WHERE id=$1 AND user_id=$2 AND deleted_at IS NULL`, id, u.ID)
	if err != nil || tag.RowsAffected() != 1 {
		problem(w, 404, "domain not found")
		return
	}
	a.audit(r.Context(), u.ID, "domain.deleted", id.String(), map[string]any{})
	w.WriteHeader(204)
}
func (a *App) ownedDomain(r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		return uuid.Nil, false
	}
	u := userFrom(r.Context())
	var found uuid.UUID
	err = a.db.QueryRow(r.Context(), `SELECT id FROM domains WHERE id=$1 AND user_id=$2 AND deleted_at IS NULL`, id, u.ID).Scan(&found)
	return found, err == nil
}
func (a *App) listRecords(w http.ResponseWriter, r *http.Request) {
	id, ok := a.ownedDomain(r)
	if !ok {
		problem(w, 404, "domain not found")
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT id,name,type,value,port,priority,ttl FROM records WHERE domain_id=$1 ORDER BY name,type`, id)
	if err != nil {
		problem(w, 500, "query failed")
		return
	}
	defer rows.Close()
	out := []record{}
	for rows.Next() {
		var x record
		_ = rows.Scan(&x.ID, &x.Name, &x.Type, &x.Value, &x.Port, &x.Priority, &x.TTL)
		out = append(out, x)
	}
	writeJSON(w, 200, out)
}
func (a *App) createRecord(w http.ResponseWriter, r *http.Request) {
	id, ok := a.ownedDomain(r)
	if !ok {
		problem(w, 404, "domain not found")
		return
	}
	var x record
	if !decodeJSON(w, r, &x) {
		return
	}
	x.Type = strings.ToUpper(x.Type)
	if x.Name == "" {
		x.Name = "@"
	}
	if x.TTL == 0 {
		x.TTL = 60
	}
	allowed := map[string]bool{"A": true, "AAAA": true, "CNAME": true, "TXT": true, "SRV": true, "TUNNEL": true}
	if !allowed[x.Type] || x.Value == "" {
		problem(w, 400, "invalid record")
		return
	}
	if x.Type == "TUNNEL" {
		var exists bool
		u := userFrom(r.Context())
		tunnelID := strings.SplitN(x.Value, "/", 2)[0]
		_ = a.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM tunnels WHERE id::text=$1 AND user_id=$2 AND NOT revoked)`, tunnelID, u.ID).Scan(&exists)
		if !exists {
			problem(w, 400, "tunnel is not active")
			return
		}
	}
	x.ID = uuid.New()
	err := a.db.QueryRow(r.Context(), `INSERT INTO records(id,domain_id,name,type,value,port,priority,ttl) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`, x.ID, id, x.Name, x.Type, x.Value, x.Port, x.Priority, x.TTL).Scan(&x.ID)
	if err != nil {
		problem(w, 409, "record already exists or is invalid")
		return
	}
	writeJSON(w, 201, x)
}
func (a *App) deleteRecord(w http.ResponseWriter, r *http.Request) {
	id, ok := a.ownedDomain(r)
	if !ok {
		problem(w, 404, "domain not found")
		return
	}
	rid, err := uuid.Parse(chi.URLParam(r, "recordID"))
	if err != nil {
		problem(w, 400, "invalid record id")
		return
	}
	tag, err := a.db.Exec(r.Context(), `DELETE FROM records WHERE id=$1 AND domain_id=$2`, rid, id)
	if err != nil || tag.RowsAffected() != 1 {
		problem(w, 404, "record not found")
		return
	}
	w.WriteHeader(204)
}

func scanOne[T any](row pgx.Row, scan func(T) []any) (T, error) {
	var out T
	err := row.Scan(scan(out)...)
	return out, err
}
