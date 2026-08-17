package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"nhooyr.io/websocket"
)

type tunnelMessage struct {
	Type    string              `json:"type"`
	ID      string              `json:"id,omitempty"`
	Method  string              `json:"method,omitempty"`
	Path    string              `json:"path,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
	Status  int                 `json:"status,omitempty"`
	Body    string              `json:"body,omitempty"`
	Error   string              `json:"error,omitempty"`
}
type tunnelConn struct {
	id      uuid.UUID
	conn    *websocket.Conn
	send    sync.Mutex
	pending sync.Map
}
type tunnelHub struct {
	mu    sync.RWMutex
	conns map[uuid.UUID]*tunnelConn
}

func newTunnelHub() *tunnelHub { return &tunnelHub{conns: map[uuid.UUID]*tunnelConn{}} }
func (h *tunnelHub) set(id uuid.UUID, c *tunnelConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if old := h.conns[id]; old != nil {
		_ = old.conn.Close(websocket.StatusNormalClosure, "replaced")
	}
	h.conns[id] = c
}
func (h *tunnelHub) remove(id uuid.UUID, c *tunnelConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns[id] == c {
		delete(h.conns, id)
	}
}
func (h *tunnelHub) get(id uuid.UUID) *tunnelConn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conns[id]
}

func (a *App) createEnrollment(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name string `json:"name"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.Name == "" {
		problem(w, 400, "name is required")
		return
	}
	plain, hash, err := randomToken(32)
	if err != nil {
		problem(w, 500, "token creation failed")
		return
	}
	u := userFrom(r.Context())
	_, err = a.db.Exec(r.Context(), `INSERT INTO enrollment_tokens(token_hash,user_id,tunnel_name,expires_at) VALUES($1,$2,$3,now()+interval '15 minutes')`, hash, u.ID, input.Name)
	if err != nil {
		problem(w, 500, "token creation failed")
		return
	}
	writeJSON(w, 201, map[string]any{"token": plain, "expiresIn": 900})
}
func (a *App) enrollTunnel(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token string `json:"token"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		problem(w, 500, "transaction failed")
		return
	}
	defer tx.Rollback(r.Context())
	var userID uuid.UUID
	var name string
	err = tx.QueryRow(r.Context(), `UPDATE enrollment_tokens SET used_at=now() WHERE token_hash=$1 AND used_at IS NULL AND expires_at>now() RETURNING user_id,tunnel_name`, tokenHash(input.Token)).Scan(&userID, &name)
	if err != nil {
		problem(w, 401, "invalid or expired enrollment token")
		return
	}
	client, clientHash, _ := randomToken(32)
	id := uuid.New()
	_, err = tx.Exec(r.Context(), `INSERT INTO tunnels(id,user_id,name,client_token_hash) VALUES($1,$2,$3,$4)`, id, userID, name, clientHash)
	if err != nil {
		problem(w, 409, "tunnel name already exists")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		problem(w, 500, "enrollment failed")
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "name": name, "clientToken": client, "gateway": a.Config.PublicBaseURL})
}
func (a *App) connectTunnel(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	var id uuid.UUID
	err := a.db.QueryRow(r.Context(), `UPDATE tunnels SET last_seen_at=now() WHERE client_token_hash=$1 AND NOT revoked RETURNING id`, tokenHash(token)).Scan(&id)
	if err != nil {
		problem(w, 401, "invalid tunnel credential")
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"*"}})
	if err != nil {
		return
	}
	tc := &tunnelConn{id: id, conn: conn}
	a.hub.set(id, tc)
	defer a.hub.remove(id, tc)
	for {
		_, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var msg tunnelMessage
		if json.Unmarshal(data, &msg) != nil || msg.Type != "response" {
			continue
		}
		if value, ok := tc.pending.LoadAndDelete(msg.ID); ok {
			value.(chan tunnelMessage) <- msg
		}
	}
}
func (a *App) listTunnels(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	rows, err := a.db.Query(r.Context(), `SELECT id,name,revoked,last_seen_at,created_at FROM tunnels WHERE user_id=$1 ORDER BY created_at DESC`, u.ID)
	if err != nil {
		problem(w, 500, "query failed")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id uuid.UUID
		var name string
		var revoked bool
		var last *time.Time
		var created time.Time
		_ = rows.Scan(&id, &name, &revoked, &last, &created)
		out = append(out, map[string]any{"id": id, "name": name, "revoked": revoked, "connected": a.hub.get(id) != nil, "lastSeenAt": last, "createdAt": created})
	}
	writeJSON(w, 200, out)
}
func (a *App) revokeTunnel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		problem(w, 400, "invalid tunnel id")
		return
	}
	tag, err := a.db.Exec(r.Context(), `UPDATE tunnels SET revoked=true,client_token_hash=NULL WHERE id=$1 AND user_id=$2`, id, u.ID)
	if err != nil || tag.RowsAffected() != 1 {
		problem(w, 404, "tunnel not found")
		return
	}
	if c := a.hub.get(id); c != nil {
		_ = c.conn.Close(websocket.StatusPolicyViolation, "revoked")
	}
	w.WriteHeader(204)
}

func (c *tunnelConn) roundTrip(ctx context.Context, msg tunnelMessage) (tunnelMessage, error) {
	msg.Type = "request"
	msg.ID = uuid.NewString()
	ch := make(chan tunnelMessage, 1)
	c.pending.Store(msg.ID, ch)
	defer c.pending.Delete(msg.ID)
	raw, _ := json.Marshal(msg)
	c.send.Lock()
	err := c.conn.Write(ctx, websocket.MessageText, raw)
	c.send.Unlock()
	if err != nil {
		return tunnelMessage{}, err
	}
	select {
	case response := <-ch:
		return response, nil
	case <-ctx.Done():
		return tunnelMessage{}, ctx.Err()
	}
}
func decodeBody(value string) []byte { data, _ := base64.StdEncoding.DecodeString(value); return data }
