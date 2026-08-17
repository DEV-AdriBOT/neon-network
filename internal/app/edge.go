package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func (a *App) edge(w http.ResponseWriter, r *http.Request) {
	hostname, err := normalizeHostname(chi.URLParam(r, "hostname"))
	if err != nil {
		problem(w, 400, "invalid hostname")
		return
	}
	path := "/" + chi.URLParam(r, "*")
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	a.setEdgeSignature(w, hostname, path)
	if hostname == "domains.neon" {
		panel, _ := fs.Sub(panelFiles, "panel")
		copy := r.Clone(r.Context())
		copy.URL.Path = "/" + chi.URLParam(r, "*")
		spaHandler(http.FS(panel)).ServeHTTP(w, copy)
		return
	}
	var domainID uuid.UUID
	var suspended bool
	if err = a.db.QueryRow(r.Context(), `SELECT id,suspended FROM domains WHERE hostname=$1 AND deleted_at IS NULL`, hostname).Scan(&domainID, &suspended); err != nil || suspended {
		problem(w, 404, "name not found")
		return
	}
	var typ, value string
	var port *int
	err = a.db.QueryRow(r.Context(), `SELECT type,value,port FROM records WHERE domain_id=$1 AND name='@' AND type IN ('TUNNEL','A','AAAA','CNAME') ORDER BY CASE type WHEN 'TUNNEL' THEN 0 ELSE 1 END LIMIT 1`, domainID).Scan(&typ, &value, &port)
	if err != nil {
		problem(w, 502, "domain has no route")
		return
	}
	if typ == "TUNNEL" {
		a.edgeTunnel(w, r, value, path)
		return
	}
	a.edgePublic(w, r, typ, value, port, path, hostname)
}

func (a *App) setEdgeSignature(w http.ResponseWriter, hostname, path string) {
	expires := time.Now().UTC().Add(a.Config.ResolverTTL).Unix()
	message := hostname + "\n" + strconv.FormatInt(expires, 10) + "\n" + path
	w.Header().Set("X-Neon-Hostname", hostname)
	w.Header().Set("X-Neon-Expires", strconv.FormatInt(expires, 10))
	w.Header().Set("X-Neon-Signature", a.signer.signBytes([]byte(message)))
	w.Header().Set("Access-Control-Expose-Headers", "X-Neon-Hostname, X-Neon-Expires, X-Neon-Signature")
}
func (a *App) edgeTunnel(w http.ResponseWriter, r *http.Request, value, path string) {
	parts := strings.SplitN(value, "/", 2)
	id, err := uuid.Parse(parts[0])
	if err != nil {
		problem(w, 502, "invalid tunnel route")
		return
	}
	conn := a.hub.get(id)
	if conn == nil {
		problem(w, 503, "tunnel is offline")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, a.Config.MaxRequestBytes))
	if err != nil {
		problem(w, 413, "request body too large")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	headers := filteredHeaders(r.Header)
	if len(parts) == 2 && parts[1] != "" {
		headers.Set("X-Neon-Service", parts[1])
	}
	response, err := conn.roundTrip(ctx, tunnelMessage{Method: r.Method, Path: path, Headers: headers, Body: base64.StdEncoding.EncodeToString(body)})
	if err != nil {
		problem(w, 504, "tunnel request failed")
		return
	}
	for key, values := range response.Headers {
		for _, v := range values {
			w.Header().Add(key, v)
		}
	}
	if response.Status < 100 {
		response.Status = 502
	}
	w.WriteHeader(response.Status)
	_, _ = w.Write(decodeBody(response.Body))
}
func (a *App) edgePublic(w http.ResponseWriter, r *http.Request, typ, value string, port *int, path, hostname string) {
	targetHost := value
	if typ == "CNAME" {
		ips, err := net.DefaultResolver.LookupIP(r.Context(), "ip", value)
		if err != nil || len(ips) == 0 {
			problem(w, 502, "origin resolution failed")
			return
		}
		for _, ip := range ips {
			if !safePublicIP(ip.String()) {
				problem(w, 403, "private origins require Neon Tunnel")
				return
			}
		}
	} else if !safePublicIP(value) {
		problem(w, 403, "private origins require Neon Tunnel")
		return
	}
	p := 443
	if port != nil {
		p = *port
	}
	scheme := "https"
	if p == 80 {
		scheme = "http"
	}
	target, _ := url.Parse(scheme + "://" + net.JoinHostPort(targetHost, strconv.Itoa(p)))
	proxyReq := r.Clone(r.Context())
	proxyReq.URL = &url.URL{Scheme: target.Scheme, Host: target.Host, Path: strings.Split(path, "?")[0], RawQuery: r.URL.RawQuery}
	proxyReq.RequestURI = ""
	proxyReq.Host = hostname
	proxyReq.Header = filteredHeaders(r.Header)
	client := &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(proxyReq)
	if err != nil {
		problem(w, 502, "origin unavailable")
		return
	}
	defer resp.Body.Close()
	for key, values := range filteredHeaders(resp.Header) {
		for _, v := range values {
			w.Header().Add(key, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, a.Config.MaxRequestBytes))
}
func filteredHeaders(source http.Header) http.Header {
	blocked := map[string]bool{"connection": true, "proxy-connection": true, "keep-alive": true, "transfer-encoding": true, "upgrade": true, "set-cookie": false}
	out := http.Header{}
	for key, values := range source {
		if !blocked[strings.ToLower(key)] {
			for _, v := range values {
				out.Add(key, v)
			}
		}
	}
	return out
}

var _ = bytes.NewBuffer
