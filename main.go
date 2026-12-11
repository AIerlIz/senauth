package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const bootstrapKeyHex = "c7eb542f89621f5fa5787bd5c29db1682c0c79f22ef286a03f7196f1d7d2ea1b"

type Config struct {
	Host            string   `json:"host"`
	Port            int      `json:"port"`
	DB              string   `json:"db"`
	AllowPlainHTTP  bool     `json:"allow_plain_http"`
	AdminToken      string   `json:"admin_token"`
	SessionTTLDays  int      `json:"session_ttl_days"`
	PasswordMinLen  int      `json:"password_min_len"`
	TokenTTLDays    int      `json:"token_ttl_days"`
	KeyTTLDays      int      `json:"key_ttl_days"`
	CryptoKeyTrials int      `json:"crypto_key_trials"`
	LogRequests     bool     `json:"log_requests"`
	PublicURL       string   `json:"public_url"`
	ForcePlainAuth  bool     `json:"force_plain_auth"`
	TrustProxy      bool     `json:"trust_proxy"`
	TrustedProxies  []string `json:"trusted_proxies"`
	WebDir          string   `json:"web"`
	Version         string   `json:"version"`
}

func defaults() Config {
	return Config{Host: "0.0.0.0", Port: 18080, DB: "data/sen.db", AllowPlainHTTP: true,
		SessionTTLDays: 30, PasswordMinLen: 6, TokenTTLDays: 30, KeyTTLDays: 7,
		CryptoKeyTrials: 64, LogRequests: true, TrustProxy: true,
		TrustedProxies: []string{"127.0.0.1", "::1", "192.168.10.0/24"}, WebDir: "web", Version: "1.0.0"}
}

func loadConfig(path string) (Config, error) {
	c := defaults()
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	return c, nil
}

/* ---------------------------------------------------------------- store */

const schema = `
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, alipay_uid TEXT UNIQUE,
 display_name TEXT NOT NULL DEFAULT '', status INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS bindings (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
 alipay_uid TEXT NOT NULL UNIQUE, secret TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '', status INTEGER NOT NULL DEFAULT 0,
 created_at INTEGER NOT NULL, last_seen_at INTEGER);
CREATE TABLE IF NOT EXISTS secrets (secret TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 status INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, last_used_at INTEGER);
CREATE TABLE IF NOT EXISTS tokens (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 secret TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS issued_keys (key TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, ip TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, ip TEXT NOT NULL DEFAULT '', ua TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS request_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, ip TEXT NOT NULL DEFAULT '',
 method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, code INTEGER, note TEXT NOT NULL DEFAULT '', device TEXT NOT NULL DEFAULT '', ms INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_tokens_user ON tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_bindings_user ON bindings(user_id);
CREATE INDEX IF NOT EXISTS idx_log_ts ON request_log(ts);
`

type Store struct {
	db *sql.DB
}

func openStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { return nil, err }
	db, err := sql.Open("sqlite", path)
	if err != nil { return nil, err }
	db.SetMaxOpenConns(1)
	for _, p := range []string{"PRAGMA journal_mode=WAL", "PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=15000"} {
		if _, err := db.Exec(p); err != nil { return nil, err }
	}
	if _, err := db.Exec(schema); err != nil { return nil, err }
	if !hasColumn(db, "request_log", "device") { _, _ = db.Exec("ALTER TABLE request_log ADD COLUMN device TEXT NOT NULL DEFAULT ''") }
	if !hasColumn(db, "tokens", "secret") { _, _ = db.Exec("ALTER TABLE tokens ADD COLUMN secret TEXT NOT NULL DEFAULT ''") }
	if !hasColumn(db, "bindings", "secret") {
		_, _ = db.Exec("ALTER TABLE bindings ADD COLUMN secret TEXT NOT NULL DEFAULT ''")
		_, _ = db.Exec(`UPDATE bindings SET secret = COALESCE(
			(SELECT s.secret FROM secrets s WHERE s.user_id=bindings.user_id AND s.status=0 ORDER BY s.created_at LIMIT 1), '')
			WHERE secret=''`)
	}
	st := &Store{db: db}
	if err := st.migrateOnce(); err != nil { return nil, err }
	return st, nil
}

func hasColumn(db *sql.DB, table, col string) bool {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil { return true }
	defer rows.Close()
	for rows.Next() {
		var cid int; var name, typ string; var notnull, pk int; var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil { continue }
		if name == col { return true }
	}
	return false
}

func (s *Store) migrateOnce() error {
	var v string
	err := s.db.QueryRow("SELECT v FROM settings WHERE k='legacy_bindings_migrated'").Scan(&v)
	if err == nil { return nil }
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM bindings").Scan(&n); err != nil { return err }
	if n == 0 {
		_, err = s.db.Exec(`INSERT INTO bindings(user_id, alipay_uid, label, created_at)
			SELECT u.id, u.alipay_uid, COALESCE(NULLIF(u.display_name,''), u.alipay_uid), u.created_at
			FROM users u WHERE u.alipay_uid IS NOT NULL AND u.alipay_uid != ''`)
		if err != nil { return err }
	}
	_, _ = s.db.Exec("INSERT OR REPLACE INTO settings(k,v) VALUES('legacy_bindings_migrated','1')")
	_, _ = s.db.Exec("UPDATE users SET alipay_uid=NULL")
	return nil
}

/* ---------------------------------------------------------------- model */

type User struct {
	ID          int64  `json:"id"`
	AlipayUID   *string `json:"alipay_uid"`
	DisplayName string `json:"display_name"`
	Status      int    `json:"status"`
	Note        string `json:"note"`
	CreatedAt   int64  `json:"created_at"`
	SecretNote  string `json:"-"`
	TokenSecret string `json:"-"`
	TokenSecretNote string `json:"-"`
}
type Binding struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"user_id"`
	AlipayUID  string `json:"alipay_uid"`
	Secret     string `json:"secret"`
	Label      string `json:"label"`
	Status     int    `json:"status"`
	CreatedAt  int64  `json:"created_at"`
	LastSeenAt *int64 `json:"last_seen_at"`
}
type Secret struct {
	Secret     string `json:"secret"`
	UserID     int64  `json:"user_id"`
	Status     int    `json:"status"`
	Note       string `json:"note"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt *int64 `json:"last_used_at"`
}
type LogRow struct {
	ID     int64  `json:"id"`
	Ts     int64  `json:"ts"`
	IP     string `json:"ip"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Code   *int   `json:"code"`
	Note   string `json:"note"`
	Ms     int64  `json:"ms"`
}

func (s *Store) users() ([]User, error) {
	rows, err := s.db.Query("SELECT id,alipay_uid,display_name,status,note,created_at FROM users ORDER BY id")
	if err != nil { return nil, err }
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.AlipayUID, &u.DisplayName, &u.Status, &u.Note, &u.CreatedAt); err != nil { return nil, err }
		out = append(out, u)
	}
	return out, nil
}

func (s *Store) bindings(userID int64, activeOnly bool) ([]Binding, error) {
	q := "SELECT id,user_id,alipay_uid,secret,label,status,created_at,last_seen_at FROM bindings WHERE user_id=?"
	if activeOnly { q += " AND status=0" }
	q += " ORDER BY created_at,id"
	rows, err := s.db.Query(q, userID)
	if err != nil { return nil, err }
	defer rows.Close()
	out := []Binding{}
	for rows.Next() {
		var b Binding
		if err := rows.Scan(&b.ID, &b.UserID, &b.AlipayUID, &b.Secret, &b.Label, &b.Status, &b.CreatedAt, &b.LastSeenAt); err != nil { return nil, err }
		out = append(out, b)
	}
	return out, nil
}

func (s *Store) secrets(userID int64) ([]Secret, error) {
	rows, err := s.db.Query("SELECT secret,user_id,status,note,created_at,last_used_at FROM secrets WHERE user_id=? ORDER BY created_at DESC", userID)
	if err != nil { return nil, err }
	defer rows.Close()
	out := []Secret{}
	for rows.Next() {
		var x Secret
		if err := rows.Scan(&x.Secret, &x.UserID, &x.Status, &x.Note, &x.CreatedAt, &x.LastUsedAt); err != nil { return nil, err }
		out = append(out, x)
	}
	return out, nil
}

func (s *Store) bindUID(uid, label string, userID *int64, secret string) (int64, error) {
	uid = strings.TrimSpace(uid)
	var owner int64
	err := s.db.QueryRow("SELECT user_id FROM bindings WHERE alipay_uid=?", uid).Scan(&owner)
	if err == nil {
		_, err = s.db.Exec("UPDATE bindings SET status=0, label=CASE WHEN ?<>'' THEN ? ELSE label END, secret=CASE WHEN ?<>'' THEN ? ELSE secret END WHERE alipay_uid=?", label, label, secret, secret, uid)
		return owner, err
	}
	if userID == nil {
		var n int
		var first int64
		_ = s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
		if n > 0 { _ = s.db.QueryRow("SELECT id FROM users ORDER BY id LIMIT 1").Scan(&first) }
		if n > 0 { userID = &first }
	}
	if userID == nil {
		res, err := s.db.Exec("INSERT INTO users(display_name,created_at) VALUES('',?)", time.Now().Unix())
		if err != nil { return 0, err }
		id, _ := res.LastInsertId(); userID = &id
	}
	lab := label
	if lab == "" { lab = uid }
	_, err = s.db.Exec(`INSERT INTO bindings(user_id,alipay_uid,secret,label,created_at) VALUES(?,?,?,?,?)
		ON CONFLICT(alipay_uid) DO UPDATE SET user_id=excluded.user_id, status=0, label=excluded.label,
		secret=CASE WHEN excluded.secret<>'' THEN excluded.secret ELSE secret END`,
		*userID, uid, secret, lab, time.Now().Unix())
	return *userID, err
}

func (s *Store) setBindingSecret(uid, secret string) {
	_, _ = s.db.Exec("UPDATE bindings SET secret=? WHERE alipay_uid=?", secret, strings.TrimSpace(uid))
}

func (s *Store) unbind(uid string) (bool, error) {
	res, err := s.db.Exec("DELETE FROM bindings WHERE alipay_uid=?", strings.TrimSpace(uid))
	if err != nil { return false, err }
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) userBySecret(sec string) (*User, *Secret, error) {
	var u User
	var x Secret
	err := s.db.QueryRow(`SELECT u.id,u.alipay_uid,u.display_name,u.status,u.note,u.created_at,s.note,
		s.secret,s.user_id,s.status,s.note,s.created_at,s.last_used_at
		FROM secrets s JOIN users u ON u.id=s.user_id WHERE s.secret=?`, sec).
		Scan(&u.ID, &u.AlipayUID, &u.DisplayName, &u.Status, &u.Note, &u.CreatedAt, &u.SecretNote,
			&x.Secret, &x.UserID, &x.Status, &x.Note, &x.CreatedAt, &x.LastUsedAt)
	if err != nil { return nil, nil, err }
	return &u, &x, nil
}

func (s *Store) issueSecret(userID int64, note string) (string, error) {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	sec := "sen_" + base64.RawURLEncoding.EncodeToString(b)
	_, err := s.db.Exec("INSERT INTO secrets(secret,user_id,note,created_at) VALUES(?,?,?,?)", sec, userID, note, time.Now().Unix())
	return sec, err
}

func (s *Store) bindingCount(secret string) int {
	var n int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM bindings WHERE secret=? AND status=0", secret).Scan(&n)
	return n
}

func (s *Store) setTokenSecret(tok, secret string) {
	_, _ = s.db.Exec("UPDATE tokens SET secret=? WHERE token=?", secret, tok)
}

func (s *Store) setSecretNote(sec, note string) {
	if len(note) > 32 { note = note[:32] }
	_, _ = s.db.Exec("UPDATE secrets SET note=? WHERE secret=?", note, sec)
}

func (s *Store) revokeSecret(sec string) (bool, error) {
	res, err := s.db.Exec("UPDATE secrets SET status=1 WHERE secret=?", sec)
	if err != nil { return false, err }
	n, _ := res.RowsAffected()
	_, _ = s.db.Exec("DELETE FROM bindings WHERE secret=?", sec)
	return n > 0, nil
}

func (s *Store) touchSecret(sec string) {
	_, _ = s.db.Exec("UPDATE secrets SET last_used_at=? WHERE secret=?", time.Now().Unix(), sec)
}

func (s *Store) issueToken(userID int64, ttl int, secret string) (string, error) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := "tok_" + base64.RawURLEncoding.EncodeToString(b)
	now := time.Now().Unix()
	_, err := s.db.Exec("INSERT INTO tokens(token,user_id,secret,created_at,expires_at) VALUES(?,?,?,?,?)", tok, userID, secret, now, now+int64(ttl))
	return tok, err
}

func (s *Store) tokenUser(tok string) (*User, error) {
	var u User
	err := s.db.QueryRow(`SELECT u.id,u.alipay_uid,u.display_name,u.status,u.note,u.created_at,t.secret,s.note
		FROM tokens t JOIN users u ON u.id=t.user_id LEFT JOIN secrets s ON s.secret=t.secret
		WHERE t.token=? AND t.revoked=0 AND t.expires_at>?`, tok, time.Now().Unix()).
		Scan(&u.ID, &u.AlipayUID, &u.DisplayName, &u.Status, &u.Note, &u.CreatedAt, &u.TokenSecret, &u.TokenSecretNote)
	if err != nil { return nil, err }
	return &u, nil
}

func (s *Store) listUsers() ([]User, error) { return s.users() }

func (s *Store) createUser(name string) (int64, error) {
	res, err := s.db.Exec("INSERT INTO users(display_name,created_at) VALUES(?,?)", name, time.Now().Unix())
	if err != nil { return 0, err }
	return res.LastInsertId()
}

func (s *Store) setDisplayName(id int64, name string) error {
	_, err := s.db.Exec("UPDATE users SET display_name=? WHERE id=?", name, id)
	return err
}
func (s *Store) setUserStatus(id int64, status int) error {
	_, err := s.db.Exec("UPDATE users SET status=? WHERE id=?", status, id)
	return err
}

/* ---------------------------------------------------------------- logs */

func (s *Store) logRow(ip, method, path string, status int, code *int, note string, ms int64, device string) {
	if len(device) > 64 { device = device[:64] }
	_, _ = s.db.Exec("INSERT INTO request_log(ts,ip,method,path,status,code,note,device,ms) VALUES(?,?,?,?,?,?,?,?,?)",
		time.Now().Unix(), ip, method, path, status, code, note, device, ms)
}

func (s *Store) recentLog(limit, offset int, authOnly bool) ([]LogRow, error) {
	q := "SELECT id,ts,ip,method,path,status,code,note,ms FROM request_log"
	if authOnly { q += " WHERE path LIKE '/api/v1/client/%'" }
	q += " ORDER BY id DESC LIMIT ? OFFSET ?"
	rows, err := s.db.Query(q, limit, offset)
	if err != nil { return nil, err }
	defer rows.Close()
	out := []LogRow{}
	for rows.Next() {
		var r LogRow
		if err := rows.Scan(&r.ID, &r.Ts, &r.IP, &r.Method, &r.Path, &r.Status, &r.Code, &r.Note, &r.Ms); err != nil { return nil, err }
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) countLog(authOnly bool) (int, error) {
	q := "SELECT COUNT(*) FROM request_log"
	if authOnly { q += " WHERE path LIKE '/api/v1/client/%'" }
	var n int
	err := s.db.QueryRow(q).Scan(&n)
	return n, err
}

func (s *Store) cleanupLogs(days int) (int64, error) {
	res, err := s.db.Exec("DELETE FROM request_log WHERE ts < ?", time.Now().Unix()-int64(days)*86400)
	if err != nil { return 0, err }
	return res.RowsAffected()
}

type Stats struct {
	Requests int `json:"requests"`
	Failed   int `json:"failed"`
	P50      int `json:"p50"`
	P95      int `json:"p95"`
	Users    int `json:"users"`
	Bound    int `json:"bound"`
	Secrets  int `json:"secrets"`
}

func (s *Store) stats() Stats {
	var st Stats
	_ = s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&st.Users)
	_ = s.db.QueryRow("SELECT COUNT(DISTINCT user_id) FROM bindings WHERE status=0").Scan(&st.Bound)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM secrets WHERE status=0").Scan(&st.Secrets)
	rows, err := s.db.Query("SELECT status,code,ms FROM request_log WHERE ts>? AND path LIKE '/api/v1/client/%'", time.Now().Unix()-86400)
	if err != nil { return st }
	defer rows.Close()
	var lat []int
	for rows.Next() {
		var status int
		var code sql.NullInt64
		var ms int
		if err := rows.Scan(&status, &code, &ms); err != nil { continue }
		st.Requests++
		if status >= 400 || (code.Valid && code.Int64 >= 400) { st.Failed++ }
		if ms > 0 { lat = append(lat, ms) }
	}
	sort.Ints(lat)
	pct := func(p float64) int {
		if len(lat) == 0 { return 0 }
		k := int(float64(len(lat)-1)*p + 0.5)
		if k >= len(lat) { k = len(lat) - 1 }
		return lat[k]
	}
	st.P50 = pct(0.5)
	st.P95 = pct(0.95)
	return st
}

/* ---------------------------------------------------------------- settings */

func (s *Store) getSetting(k string) (string, bool) {
	var v string
	err := s.db.QueryRow("SELECT v FROM settings WHERE k=?", k).Scan(&v)
	return v, err == nil
}
func (s *Store) setSetting(k, v string) {
	_, _ = s.db.Exec("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, v)
}
func (s *Store) hasPassword() bool { _, ok := s.getSetting("admin_password_hash"); return ok }

func (s *Store) setPassword(pw string, migrate bool) {
	iter := 310000
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	h := pbkdf2SHA256([]byte(pw), salt, iter, 32)
	s.setSetting("admin_password_hash", fmt.Sprintf("pbkdf2_sha256$%d$%s$%s", iter, hex.EncodeToString(salt), hex.EncodeToString(h)))
	s.setSetting("admin_password_set_at", strconv.FormatInt(time.Now().Unix(), 10))
	if migrate { s.setSetting("admin_password_migrated", "1") }
}

func (s *Store) checkPassword(pw string) bool {
	store, ok := s.getSetting("admin_password_hash")
	if !ok { return false }
	parts := strings.Split(store, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" { return false }
	iter, err := strconv.Atoi(parts[1]); if err != nil { return false }
	salt, err := hex.DecodeString(parts[2]); if err != nil { return false }
	want, err := hex.DecodeString(parts[3]); if err != nil { return false }
	got := pbkdf2SHA256([]byte(pw), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (s *Store) createSession(ttl int, ip, ua string) (string, error) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := "sess_" + base64.RawURLEncoding.EncodeToString(b)
	now := time.Now().Unix()
	_, err := s.db.Exec("INSERT INTO sessions(token,created_at,expires_at,ip,ua) VALUES(?,?,?,?,?)", tok, now, now+int64(ttl), ip, ua)
	_, _ = s.db.Exec("DELETE FROM sessions WHERE expires_at<?", now)
	return tok, err
}
func (s *Store) sessionValid(tok string) bool {
	if tok == "" { return false }
	var n int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM sessions WHERE token=? AND expires_at>?", tok, time.Now().Unix()).Scan(&n)
	return n > 0
}
func (s *Store) revokeSession(tok string) { _, _ = s.db.Exec("DELETE FROM sessions WHERE token=?", tok) }
func (s *Store) revokeOtherSessions(keep string) { _, _ = s.db.Exec("DELETE FROM sessions WHERE token<>?", keep) }

func (s *Store) clearAuth() {
	_, _ = s.db.Exec("DELETE FROM settings WHERE k LIKE 'admin_password%'")
	_, _ = s.db.Exec("DELETE FROM sessions")
}

/* ---------------------------------------------------------------- utils */

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	h := hmac.New(sha256.New, password)
	h.Write(salt)
	h.Write([]byte{0, 0, 0, 1})
	u := h.Sum(nil)
	out := make([]byte, len(u))
	copy(out, u)
	acc := make([]byte, len(u))
	copy(acc, u)
	for i := 1; i < iter; i++ {
		h.Reset()
		h.Write(u)
		u = h.Sum(u[:0])
		for j := range acc { acc[j] ^= u[j] }
	}
	_ = out
	if keyLen <= len(acc) { return acc[:keyLen] }
	return acc
}

func derive(material string, encSuffix, sigSuffix []byte) ([]byte, []byte) {
	e := sha256.Sum256(append([]byte(material), encSuffix...))
	s := sha256.Sum256(append([]byte(material), sigSuffix...))
	return e[:], s[:]
}

func canonical(v any) []byte {
	b, _ := json.Marshal(sortedJSON(v))
	return b
}

func sortedJSON(v any) any {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t { keys = append(keys, k) }
		sort.Strings(keys)
		out := make(map[string]any, len(t))
		for _, k := range keys { out[k] = sortedJSON(t[k]) }
		return out
	default:
		return v
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func b64d(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func gcmEncrypt(key, nonce, plain []byte) (ct, tag []byte, err error) {
	blk, err := aes.NewCipher(key); if err != nil { return nil, nil, err }
	g, err := cipher.NewGCM(blk); if err != nil { return nil, nil, err }
	sealed := g.Seal(nil, nonce, plain, nil)
	return sealed[:len(sealed)-16], sealed[len(sealed)-16:], nil
}

func gcmDecrypt(key, nonce, ct, tag []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key); if err != nil { return nil, err }
	g, err := cipher.NewGCM(blk); if err != nil { return nil, err }
	return g.Open(nil, nonce, append(append([]byte{}, ct...), tag...), nil)
}

func bootstrapEncrypt(plain []byte) map[string]string {
	key, _ := hex.DecodeString(bootstrapKeyHex)
	nonce := make([]byte, 12); _, _ = rand.Read(nonce)
	ct, tag, err := gcmEncrypt(key, nonce, plain)
	if err != nil { return map[string]string{} }
	return map[string]string{"nonce": b64(nonce), "ct": b64(ct), "tag": b64(tag)}
}

/* ---------------------------------------------------------------- server */

type Server struct {
	cfg     Config
	store   *Store
	started time.Time
	webDir  string
	mu      sync.Mutex
	fails   map[string]failState
}

type failState struct { count int; until int64 }

var adminPrefixes = []string{"/debug/api/v1/client", "/api/v1/client", "/debug/api/v1", "/api/v1", "/client", "/debug"}

func stripPrefix(path string) string {
	for i := 0; i < 4; i++ {
		hit := false
		for _, p := range adminPrefixes {
			if path == p { return "/" }
			if strings.HasPrefix(path, p+"/") { path = path[len(p):]; hit = true; break }
		}
		if !hit { break }
	}
	return path
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if host == "" { host = r.RemoteAddr }
	if s.cfg.TrustProxy {
		for _, netCIDR := range s.cfg.TrustedProxies {
			if strings.Contains(netCIDR, "/") {
				_, n, err := net.ParseCIDR(netCIDR)
				if err == nil && n.Contains(net.ParseIP(host)) {
					if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
						return strings.TrimSpace(strings.Split(fwd, ",")[0])
					}
				}
			} else if netCIDR == host {
				if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
					return strings.TrimSpace(strings.Split(fwd, ",")[0])
				}
			}
		}
	}
	return host
}

type resp struct {
	status int
	json   any
	raw    []byte
	ctype  string
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	ip := s.clientIP(r)
	rawPath := r.URL.Path
	path := stripPrefix(strings.TrimRight(rawPath, "/"))
	if path == "" { path = "/" }
	note := ""
	device := ""
	res := s.route(w, r, path, body, ip, &note, &device)
	if res.raw != nil {
		if res.ctype == "" { res.ctype = "application/octet-stream" }
		w.Header().Set("Content-Type", res.ctype)
		w.WriteHeader(res.status)
		_, _ = w.Write(res.raw)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(res.status)
		_ = json.NewEncoder(w).Encode(res.json)
	}
	ms := time.Since(start).Milliseconds()
	if s.cfg.LogRequests && path != "/healthz" && path != "/health" && path != "/favicon.ico" {
		var code *int
		if m, ok := res.json.(map[string]any); ok {
			if c, ok := m["code"].(int); ok { code = &c }
		}
		status := res.status
		if path == "/admin/assets" || strings.HasPrefix(path, "/admin/assets/") { status = 200 }
		s.store.logRow(ip, r.Method, rawPath, status, code, note, ms, device)
	}
}

func (s *Server) route(w http.ResponseWriter, r *http.Request, path string, body []byte, ip string, note *string, device *string) resp {
	if path == "/" || path == "/admin" || path == "/admin/account" || path == "/admin/logs" || path == "/admin/settings" {
		if r.Method == "GET" {
			return s.adminHTML()
		}
	}
	if strings.HasPrefix(path, "/admin/assets/") && r.Method == "GET" {
		return s.static(strings.TrimPrefix(path, "/admin/assets/"))
	}
	if path == "/healthz" || path == "/health" {
		return resp{status: 200, json: map[string]any{"ok": true, "service": "sen-auth", "time": time.Now().Unix()}}
	}
	if strings.HasPrefix(path, "/admin/api/") || strings.HasPrefix(path, "/admin/") {
		return s.admin(r, path, body, ip, note, device)
	}
	if path == "/auth/key" {
		if s.cfg.ForcePlainAuth {
			*note = "key disabled (force plain)"
			return resp{status: 200, json: map[string]any{"code": 200, "msg": "ok", "data": map[string]any{}}}
		}
		key, _ := s.issueKey(ip)
		data := bootstrapEncrypt(canonical(map[string]any{"encrypt_key": key, "issued_at": time.Now().Unix()}))
		*note = "issued key"
		return resp{status: 200, json: map[string]any{"code": 200, "msg": "ok", "data": data}}
	}
	if path == "/auth/login" && r.Method == "POST" { return s.login(body, note, device) }
	if path == "/auth/me" && r.Method == "GET" { return s.me(r, note, device) }
	return resp{status: 404, json: map[string]any{"code": 404, "msg": "not_found", "data": map[string]any{}}}
}

func (s *Server) adminHTML() resp {
	b, err := os.ReadFile(filepath.Join(s.webDir, "index.html"))
	if err != nil { return resp{status: 500, raw: []byte("missing web/index.html"), ctype: "text/plain; charset=UTF-8"} }
	if icons, ierr := os.ReadFile(filepath.Join(s.webDir, "icons.svg")); ierr == nil {
		b = []byte(strings.Replace(string(b), "<!--ICONS-->", string(icons), 1))
	}
	return resp{status: 200, raw: b, ctype: "text/html; charset=UTF-8"}
}

func (s *Server) static(name string) resp {
	if strings.Contains(name, "/") || strings.Contains(name, "..") {
		return resp{status: 404, json: map[string]any{"code": 404}}
	}
	b, err := os.ReadFile(filepath.Join(s.webDir, name))
	if err != nil { return resp{status: 404, json: map[string]any{"code": 404}} }
	ctype := "application/octet-stream"
	switch filepath.Ext(name) {
	case ".js": ctype = "text/javascript; charset=UTF-8"
	case ".css": ctype = "text/css; charset=UTF-8"
	case ".svg": ctype = "image/svg+xml"
	case ".html": ctype = "text/html; charset=UTF-8"
	case ".json": ctype = "application/json; charset=UTF-8"
	case ".png": ctype = "image/png"
	case ".jpg", ".jpeg": ctype = "image/jpeg"
	}
	return resp{status: 200, raw: b, ctype: ctype}
}

func (s *Server) admin(r *http.Request, path string, body []byte, ip string, note *string, device *string) resp {
	*device = "后台"
	act := strings.TrimPrefix(path, "/admin/")
	act = strings.TrimPrefix(act, "api/")
	act = strings.Trim(act, "/")
	var payload map[string]any
	_ = json.Unmarshal(body, &payload)

	tok := r.Header.Get("X-Admin-Token")
	if tok == "" {
		if m := regexp.MustCompile(`(?i)bearer\s+(.+)`).FindStringSubmatch(r.Header.Get("Authorization")); m != nil { tok = strings.TrimSpace(m[1]) }
	}

	if act == "authinfo" {
		return resp{200, map[string]any{"code": 200, "initialized": s.store.hasPassword(), "min_len": s.cfg.PasswordMinLen}, nil, ""}
	}
	if act == "setup" && r.Method == "POST" {
		if s.store.hasPassword() { return resp{409, map[string]any{"code": 409, "msg": "已初始化，请直接登录"}, nil, ""} }
		pw, _ := payload["password"].(string)
		if len([]rune(pw)) < s.cfg.PasswordMinLen { return resp{400, map[string]any{"code": 400, "msg": fmt.Sprintf("口令至少 %d 位", s.cfg.PasswordMinLen)}, nil, ""} }
		s.store.setPassword(pw, false)
		s.store.revokeOtherSessions("")
		sess, _ := s.store.createSession(s.cfg.SessionTTLDays*86400, ip, r.UserAgent())
		*note = "初始化口令"
		return resp{200, map[string]any{"code": 200, "token": sess}, nil, ""}
	}
	if act == "login" && r.Method == "POST" {
		s.mu.Lock()
		f := s.fails[ip]
		if f.until > time.Now().Unix() {
			left := f.until - time.Now().Unix(); s.mu.Unlock()
			return resp{429, map[string]any{"code": 429, "msg": fmt.Sprintf("尝试过多，请 %d 秒后再试", left)}, nil, ""}
		}
		s.mu.Unlock()
		pw, _ := payload["password"].(string)
		if !s.store.checkPassword(pw) {
			s.mu.Lock()
			f = s.fails[ip]; f.count++
			if f.count >= 5 { f.until = time.Now().Unix() + 60 }
			s.fails[ip] = f
			s.mu.Unlock()
			*note = "口令错误"
			return resp{401, map[string]any{"code": 401, "msg": "口令不对"}, nil, ""}
		}
		s.mu.Lock(); delete(s.fails, ip); s.mu.Unlock()
		sess, _ := s.store.createSession(s.cfg.SessionTTLDays*86400, ip, r.UserAgent())
		*note = "登录成功"
		return resp{200, map[string]any{"code": 200, "token": sess}, nil, ""}
	}

	if !s.store.sessionValid(tok) { *note = "未登录"; return resp{401, map[string]any{"code": 401, "msg": "unauthorized"}, nil, ""} }

	switch act {
	case "logout":
		s.store.revokeSession(tok); return ok()
	case "password":
		cur, _ := payload["current"].(string); nw, _ := payload["new"].(string)
		if !s.store.checkPassword(cur) { return resp{401, map[string]any{"code": 401, "msg": "当前口令不对"}, nil, ""} }
		if len([]rune(nw)) < s.cfg.PasswordMinLen { return resp{400, map[string]any{"code": 400, "msg": "新口令太短"}, nil, ""} }
		s.store.setPassword(nw, false)
		s.store.revokeOtherSessions(tok)
		return ok()
	case "state":
		return s.state(ip)
	case "bind":
		rawUID, _ := payload["uid"].(string)
		uid := ""
		if m := regexp.MustCompile(`\d{15,20}`).FindString(rawUID); m != "" { uid = m } else {
			return resp{400, map[string]any{"code": 400, "msg": "UID 应为 15–20 位数字（可以带 /bind 前缀）"}, nil, ""}
		}
		label, _ := payload["label"].(string)
		var owner *int64
		if v, ok := payload["user_id"].(float64); ok { id := int64(v); owner = &id }
		secret, _ := payload["secret"].(string)
		userID, err := s.store.bindUID(uid, label, owner, secret)
		issued := ""
		if err == nil && secret == "" {
			if secs, _ := s.store.secrets(userID); len(secs) > 0 {
				for _, x := range secs { if x.Status == 0 { secret = x.Secret; break } }
			}
			if secret == "" { secret, _ = s.store.issueSecret(userID, "首次绑定自动发放"); issued = secret }
			s.store.setBindingSecret(uid, secret)
		}
		if err != nil { return resp{500, map[string]any{"code": 500, "msg": err.Error()}, nil, ""} }
		out := map[string]any{"code": 200, "user_id": userID}
		if issued != "" { out["secret"] = issued }
		*note = "admin bind " + uid
		return resp{200, out, nil, ""}
	case "unbind":
		uid, _ := payload["uid"].(string)
		removed, err := s.store.unbind(uid)
		if err != nil { return resp{500, map[string]any{"code": 500, "msg": err.Error()}, nil, ""} }
		*note = "admin unbind " + uid
		return resp{200, map[string]any{"code": 200, "removed": removed}, nil, ""}
	case "user":
		uid, _ := payload["uid"].(string)
		name, _ := payload["display_name"].(string)
		userID, err := s.store.bindUID(uid, name, nil, "")
		if err != nil { return resp{500, map[string]any{"code": 500, "msg": err.Error()}, nil, ""} }
		sec, _ := s.store.issueSecret(userID, "")
		return resp{200, map[string]any{"code": 200, "user_id": userID, "secret": sec}, nil, ""}
	case "secret":
		var uid int64
		if v, ok := payload["user_id"].(float64); ok { uid = int64(v) }
		if uid == 0 {
			if us, _ := s.store.users(); len(us) > 0 { uid = us[0].ID } else {
				id, cerr := s.store.createUser("森")
				if cerr != nil { return resp{500, map[string]any{"code": 500, "msg": cerr.Error()}, nil, ""} }
				uid = id
			}
		}
		note, _ := payload["note"].(string)
		sec, err := s.store.issueSecret(uid, note)
		if err != nil { return resp{500, map[string]any{"code": 500, "msg": err.Error()}, nil, ""} }
		return resp{200, map[string]any{"code": 200, "secret": sec, "user_id": uid}, nil, ""}
	case "secret-note":
		sec, _ := payload["secret"].(string)
		note, _ := payload["note"].(string)
		s.store.setSecretNote(sec, strings.TrimSpace(note))
		return ok()
	case "revoke":
		sec, _ := payload["secret"].(string)
		okRev, _ := s.store.revokeSecret(sec)
		return resp{200, map[string]any{"code": 200, "revoked": okRev}, nil, ""}
	case "ban":
		var uid int64
		if v, ok := payload["user_id"].(float64); ok { uid = int64(v) }
		status := 1
		if v, ok := payload["status"].(float64); ok { status = int(v) }
		_ = s.store.setUserStatus(uid, status)
		return ok()
	case "account":
		name, _ := payload["name"].(string)
		var uid int64
		if v, ok := payload["user_id"].(float64); ok { uid = int64(v) }
		if uid == 0 { if us, _ := s.store.users(); len(us) > 0 { uid = us[0].ID } }
		if strings.TrimSpace(name) == "" { return resp{400, map[string]any{"code": 400, "msg": "名称不能为空"}, nil, ""} }
		_ = s.store.setDisplayName(uid, name)
		return ok()
	case "users":
		us, _ := s.store.listUsers()
		for i := range us {
			bs, _ := s.store.bindings(us[i].ID, false)
			us[i].Note = fmt.Sprintf("%d", len(bs))
		}
		return resp{200, us, nil, ""}
	case "log":
		limit := 50; offset := 0
		if v, ok := payload["limit"].(float64); ok { limit = int(v) }
		if v, ok := payload["offset"].(float64); ok { offset = int(v) }
		authOnly := true
		if v, ok := payload["all"].(bool); ok && v { authOnly = false }
		rows, _ := s.store.recentLog(limit, offset, authOnly)
		total, _ := s.store.countLog(authOnly)
		return resp{200, map[string]any{"code": 200, "log": rows, "has_more": offset+len(rows) < total, "total": total}, nil, ""}
	case "settings":
		if r.Method == "POST" && payload != nil {
			if v, ok := payload["log_requests"].(bool); ok {
				s.cfg.LogRequests = v
				val := "0"; if v { val = "1" }
				s.store.setSetting("log_requests", val)
			}
		}
		val, okv := s.store.getSetting("log_requests")
		lr := s.cfg.LogRequests
		if okv { lr = val == "1" }
		return resp{200, map[string]any{"code": 200, "settings": map[string]any{"log_requests": lr}}, nil, ""}
	case "export":
		rows, _ := s.store.recentLog(5000, 0, true)
		buf := &strings.Builder{}
		cw := csv.NewWriter(buf)
		_ = cw.Write([]string{"id", "ts", "ip", "method", "path", "status", "code", "ms", "note"})
		for _, row := range rows {
			code := ""
			if row.Code != nil { code = strconv.Itoa(*row.Code) }
			_ = cw.Write([]string{strconv.FormatInt(row.ID, 10), time.Unix(row.Ts, 0).Format("2006-01-02 15:04:05"),
				row.IP, row.Method, row.Path, strconv.Itoa(row.Status), code, strconv.FormatInt(row.Ms, 10), row.Note})
		}
		cw.Flush()
		return resp{200, nil, []byte(buf.String()), "text/csv; charset=UTF-8"}
	case "cleanup":
		days := 30
		if v, ok := payload["keep_days"].(float64); ok { days = int(v) }
		n, _ := s.store.cleanupLogs(days)
		return resp{200, map[string]any{"code": 200, "deleted": n}, nil, ""}
	case "restart":
		go func() { time.Sleep(400 * time.Millisecond); os.Exit(0) }()
		return ok()
	}
	return resp{404, map[string]any{"code": 404, "msg": "not_found"}, nil, ""}
}

func deviceLabel(note, secret string) string {
	if note != "" { return note }
	if secret == "" { return "" }
	if len(secret) > 16 { return "设备 " + secret[:10] + "…" + secret[len(secret)-4:] }
	return "设备 " + secret
}

func ok() resp { return resp{200, map[string]any{"code": 200}, nil, ""} }

func (s *Server) state(ip string) resp {
	us, _ := s.store.users()
	usersOut := make([]map[string]any, 0, len(us))
	for _, u := range us {
		bs, _ := s.store.bindings(u.ID, false)
		secs, _ := s.store.secrets(u.ID)
		m := map[string]any{"id": u.ID, "alipay_uid": u.AlipayUID, "display_name": u.DisplayName, "status": u.Status,
			"note": u.Note, "created_at": u.CreatedAt, "bindings": bs, "secrets": secs}
		usersOut = append(usersOut, m)
	}
	st := s.store.stats()
	recent, _ := s.store.recentLog(30, 0, true)
	svc := map[string]any{
		"version": s.cfg.Version, "uptime_s": int64(time.Since(s.started).Seconds()),
		"host": s.cfg.Host, "port": s.cfg.Port, "tls": !s.cfg.AllowPlainHTTP,
		"db": s.cfg.DB, "public_url": strings.TrimRight(s.cfg.PublicURL, "/"),
		"key_disabled": s.cfg.ForcePlainAuth,
		"token_ttl_days": s.cfg.TokenTTLDays, "key_ttl_days": s.cfg.KeyTTLDays,
		"requests": st.Requests, "failed": st.Failed, "p50": st.P50, "p95": st.P95,
		"users": st.Users, "bound": st.Bound, "secrets": st.Secrets,
	}
	return resp{200, map[string]any{"code": 200, "service": svc, "users": usersOut, "log": recent}, nil, ""}
}

/* ---------------------------------------------------------------- client */

func (s *Server) issueKey(ip string) (string, error) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	key := hex.EncodeToString(b)
	now := time.Now().Unix()
	_, err := s.dbExec("INSERT INTO issued_keys(key,created_at,expires_at,ip) VALUES(?,?,?,?)", key, now, now+int64(s.cfg.KeyTTLDays)*86400, ip)
	return key, err
}

func (s *Server) dbExec(q string, args ...any) (any, error) { return s.store.db.Exec(q, args...) }

func (s *Server) login(body []byte, note *string, device *string) resp {
	payload, _, err := s.decodeBody(body)
	if err != nil {
		*note = "undecryptable envelope"
		return resp{200, map[string]any{"code": 401, "msg": "client_crypto_failed", "data": map[string]any{}}, nil, ""}
	}
	if payload == nil {
		return resp{200, map[string]any{"code": 400, "msg": "bad_request", "data": map[string]any{}}, nil, ""}
	}
	sec := pickSecret(payload)
	var user *User
	if sec != "" {
		user, _, err = s.store.userBySecret(sec)
		if err != nil { user = nil }
	}
	if user == nil {
		for _, v := range payload {
			if sv, ok := v.(string); ok && len(sv) > 6 && len(sv) < 200 {
				if u, _, e := s.store.userBySecret(sv); e == nil { user = u; sec = sv; break }
			}
		}
	}
	if user == nil { *note = "secret_invalid"; return resp{200, map[string]any{"code": 401, "msg": "secret_invalid", "data": map[string]any{}}, nil, ""} }
	_, sx, _ := s.store.userBySecret(sec)
	if sx != nil && sx.Status != 0 { *note = "secret_revoked"; return resp{200, map[string]any{"code": 401, "msg": "secret_invalid", "data": map[string]any{}}, nil, ""} }
	if user.Status != 0 {
		*note = "user_banned"
		info := s.userInfo(*user, sec)
		info["status"] = user.Status
		return resp{200, map[string]any{"code": 403, "msg": "封禁 user_banned", "data": map[string]any{"ok": false, "reason": "user_banned", "userInfo": info}}, nil, ""}
	}
	s.store.touchSecret(sec)
	*device = deviceLabel(user.SecretNote, sec)
	tok, _ := s.store.issueToken(user.ID, s.cfg.TokenTTLDays*86400, sec)
	info := s.userInfo(*user, sec)
	*note = "login ok"
	return resp{200, map[string]any{"code": 200, "msg": "ok", "data": map[string]any{
		"token": tok, "accessToken": tok, "access_token": tok, "tokenType": "Bearer",
		"expiresIn": s.cfg.TokenTTLDays * 86400, "userInfo": info,
		"allowedUids": info["allowedUids"],
	}}, nil, ""}
}

func pickSecret(payload map[string]any) string {
	for _, k := range []string{"secret", "user_secret", "userSecret", "key", "token"} {
		if v, ok := payload[k].(string); ok && v != "" { return v }
	}
	return ""
}

func (s *Server) me(r *http.Request, note *string, device *string) resp {
	tok := ""
	if m := regexp.MustCompile(`(?i)bearer\s+(.+)`).FindStringSubmatch(r.Header.Get("Authorization")); m != nil { tok = strings.TrimSpace(m[1]) }
	if tok == "" { tok = r.URL.Query().Get("token") }
	if tok == "" { *note = "no token"; return resp{200, map[string]any{"code": 401, "msg": "token_invalid", "data": map[string]any{}}, nil, ""} }
	user, err := s.store.tokenUser(tok)
	if err != nil { *note = "token invalid"; return resp{200, map[string]any{"code": 401, "msg": "token_invalid", "data": map[string]any{}}, nil, ""} }
	if user.TokenSecret == "" {
		if secs, _ := s.store.secrets(user.ID); len(secs) > 0 {
			var pick Secret
			anyWithBind := false
			for _, x := range secs { if x.Status == 0 && s.store.bindingCount(x.Secret) > 0 { anyWithBind = true; break } }
			for _, x := range secs {
				if x.Status != 0 { continue }
				if anyWithBind && s.store.bindingCount(x.Secret) == 0 { continue }
				lu := int64(0); if x.LastUsedAt != nil { lu = *x.LastUsedAt }
				pu := int64(0); if pick.LastUsedAt != nil { pu = *pick.LastUsedAt }
				if pick.Secret == "" || lu > pu || (lu == pu && x.CreatedAt > pick.CreatedAt) { pick = x }
			}
			if pick.Secret != "" {
				user.TokenSecret, user.TokenSecretNote = pick.Secret, pick.Note
				s.store.setTokenSecret(tok, user.TokenSecret)
			}
		}
	}
	*device = deviceLabel(user.TokenSecretNote, user.TokenSecret)
	info := s.userInfo(*user, user.TokenSecret)
	if user.Status != 0 {
		*note = "user_banned"
		info["ok"] = false; info["reason"] = "user_banned"
		return resp{200, map[string]any{"code": 403, "msg": "封禁 user_banned", "data": info}, nil, ""}
	}
	*note = "me ok"
	return resp{200, map[string]any{"code": 200, "msg": "ok", "data": info}, nil, ""}
}

func (s *Server) userInfo(u User, secret string) map[string]any {
	bs, _ := s.store.bindings(u.ID, true)
	if secret != "" {
		filtered := bs[:0]
		for _, b := range bs { if b.Secret == secret { filtered = append(filtered, b) } }
		bs = filtered
	}
	labels := []string{}
	accounts := []map[string]any{}
	bindings := []map[string]any{}
	allowed := []string{}
	for _, b := range bs {
		l := b.Label; if l == "" { l = b.AlipayUID }
		labels = append(labels, l)
		accounts = append(accounts, map[string]any{"id": b.ID, "userId": u.ID, "provider": "alipay",
			"externalUid": b.AlipayUID, "external_uid": b.AlipayUID, "status": 0})
		disp := u.DisplayName; if disp == "" { disp = l }
		bindings = append(bindings, map[string]any{"id": b.ID, "platform": "alipay", "platformUserId": b.AlipayUID,
			"displayName": disp, "extra": map[string]any{}})
		allowed = append(allowed, b.AlipayUID)
	}
	name := u.DisplayName
	if name == "" && len(labels) > 0 { name = labels[0] }
	return map[string]any{"id": u.ID, "status": u.Status, "displayName": name,
		"accounts": accounts, "platformBindings": bindings, "allowedUids": allowed}
}

/* ---------------------------------------------------------------- crypto */

func (s *Server) decodeBody(body []byte) (map[string]any, string, error) {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil { return nil, "", err }
	if _, ok := obj["nonce"]; !ok { return obj, "", nil }
	if _, ok := obj["sig"]; !ok { return nil, "", fmt.Errorf("not envelope") }
	keys := []string{}
	rows, _ := s.store.db.Query("SELECT key FROM issued_keys ORDER BY created_at DESC LIMIT ?", s.cfg.CryptoKeyTrials)
	for rows != nil && rows.Next() {
		var k string
		_ = rows.Scan(&k)
		keys = append(keys, k)
	}
	keys = append(keys, bootstrapKeyHex, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	for _, k := range keys {
		for _, suf := range [][2][]byte{{[]byte("ENC"), []byte("SIG")}, {[]byte("ENC\x00"), []byte("SIG\x00")}} {
			encKey, sigKey := derive(k, suf[0], suf[1])
			core := map[string]any{"ct": obj["ct"], "nonce": obj["nonce"], "tag": obj["tag"], "ts": obj["ts"]}
			mac := hmac.New(sha256.New, sigKey)
			mac.Write(canonical(core))
			want := hex.EncodeToString(mac.Sum(nil))
			if subtle.ConstantTimeCompare([]byte(want), []byte(fmt.Sprint(obj["sig"]))) != 1 { continue }
			nonce, e1 := b64d(fmt.Sprint(obj["nonce"]))
			ct, e2 := b64d(fmt.Sprint(obj["ct"]))
			tag, e3 := b64d(fmt.Sprint(obj["tag"]))
			if e1 != nil || e2 != nil || e3 != nil { continue }
			plain, err := gcmDecrypt(encKey, nonce, ct, tag)
			if err != nil { continue }
			var out map[string]any
			if err := json.Unmarshal(plain, &out); err == nil { return out, k, nil }
		}
	}
	return nil, "", fmt.Errorf("cannot decrypt")
}

/* ---------------------------------------------------------------- main */

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		url := os.Getenv("SEN_HEALTH_URL")
		if url == "" { url = "http://127.0.0.1:18080/healthz" }
		cli := http.Client{Timeout: 3 * time.Second}
		res, err := cli.Get(url)
		if err != nil || res.StatusCode != 200 { os.Exit(1) }
		os.Exit(0)
	}
	cfgPath := "config.json"
	if len(os.Args) > 2 && os.Args[1] == "--config" { cfgPath = os.Args[2] }
	cfg, err := loadConfig(cfgPath)
	if err != nil { fmt.Fprintln(os.Stderr, "config:", err); os.Exit(1) }
	if lr, ok := os.LookupEnv("SEN_LOG_REQUESTS"); ok { cfg.LogRequests = lr == "1" }
	st, err := openStore(cfg.DB)
	if err != nil { fmt.Fprintln(os.Stderr, "db:", err); os.Exit(1) }
	srv := &Server{cfg: cfg, store: st, started: time.Now(), webDir: cfg.WebDir, fails: map[string]failState{}}
	if !st.hasPassword() {
		if strings.TrimSpace(cfg.AdminToken) != "" {
			st.setPassword(strings.TrimSpace(cfg.AdminToken), true)
			fmt.Println("[sen-go] migrated admin_token to password")
		} else {
			fmt.Println("[sen-go] no admin password yet: open /admin to initialize")
		}
	}
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	fmt.Printf("[sen-go] listening on %s (db %s, web %s)\n", addr, cfg.DB, cfg.WebDir)
	if err := http.ListenAndServe(addr, srv); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
}
