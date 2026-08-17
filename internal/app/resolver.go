package app

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

type signedResolution struct {
	Hostname  string    `json:"hostname"`
	Records   []record  `json:"records"`
	ExpiresAt time.Time `json:"expiresAt"`
	KeyID     string    `json:"keyId"`
}
type resolverResponse struct {
	Resolution signedResolution `json:"resolution"`
	Signature  string           `json:"signature"`
}

func (a *App) resolve(w http.ResponseWriter, r *http.Request) {
	hostname, err := normalizeHostname(chi.URLParam(r, "hostname"))
	if err != nil {
		problem(w, 400, "invalid hostname")
		return
	}
	var domainID string
	var suspended bool
	err = a.db.QueryRow(r.Context(), `SELECT id::text,suspended FROM domains WHERE hostname=$1 AND deleted_at IS NULL`, hostname).Scan(&domainID, &suspended)
	if err != nil || suspended {
		problem(w, 404, "name not found")
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT id,name,type,value,port,priority,ttl FROM records WHERE domain_id=$1 ORDER BY name,type,value`, domainID)
	if err != nil {
		problem(w, 500, "resolution failed")
		return
	}
	defer rows.Close()
	records := []record{}
	for rows.Next() {
		var x record
		_ = rows.Scan(&x.ID, &x.Name, &x.Type, &x.Value, &x.Port, &x.Priority, &x.TTL)
		records = append(records, x)
	}
	res := signedResolution{Hostname: hostname, Records: records, ExpiresAt: time.Now().UTC().Add(a.Config.ResolverTTL), KeyID: a.signer.KeyID}
	sig, err := a.signer.sign(res)
	if err != nil {
		problem(w, 500, "signature failed")
		return
	}
	w.Header().Set("Cache-Control", "public,max-age=30")
	writeJSON(w, 200, resolverResponse{Resolution: res, Signature: sig})
}

func safePublicIP(value string) bool {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return false
	}
	return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsUnspecified() && !ip.IsMulticast()
}
