// Package service is a stdlib-only client for the Encryptoglyph /v2 service (EG-05).
//
//	eg, _ := service.New(os.Getenv("EG_URL"), service.WithTokenFile("/run/secrets/eg-token"))
//	dk, _ := eg.DataKey(ctx, "portkyl/seal", service.Context{Table: "seal"})
//	// use dk.DEK locally, persist dk.WrappedDEK
//	dek, _ := eg.DecryptDataKey(ctx, "portkyl/seal", dk.WrappedDEK, service.Context{Table: "seal"})
//
// Unwrapped DEKs are cached in memory (default 5 minutes) so a short Encryptoglyph
// outage does not stop the app.
package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Error is a non-2xx answer (Status 0 means unreachable).
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return fmt.Sprintf("encryptoglyph %d: %s", e.Status, e.Msg) }

// Context is the record context bound into the AAD. Tenant and purpose come from the key.
type Context struct {
	Table         string `json:"table"`
	RecordID      string `json:"record_id"`
	Field         string `json:"field"`
	SchemaVersion int    `json:"schema_version"`
}

func (c Context) norm() Context {
	if c.Table == "" {
		c.Table = "default"
	}
	if c.RecordID == "" {
		c.RecordID = "-"
	}
	if c.SchemaVersion == 0 {
		c.SchemaVersion = 1
	}
	return c
}

// DataKey is a fresh DEK and its wrapped form.
type DataKey struct {
	KeyID      string
	Kid        string
	DEK        []byte
	WrappedDEK string
}

type cached struct {
	dek   []byte
	until time.Time
	uses  int
}

// Client talks to one Encryptoglyph service with one app's service token.
type Client struct {
	base  string
	token string
	http  *http.Client
	ttl   time.Duration
	max   int
	mu    sync.Mutex
	cache map[string]cached
}

// Option configures a Client.
type Option func(*Client) error

// WithToken sets the egs_ service token.
func WithToken(t string) Option {
	return func(c *Client) error { c.token = strings.TrimSpace(t); return nil }
}

// WithTokenFile reads the egs_ service token from a file.
func WithTokenFile(path string) Option {
	return func(c *Client) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		c.token = strings.TrimSpace(string(b))
		return nil
	}
}

// WithHTTPClient swaps the HTTP client (mTLS through Portkyl, custom timeouts).
func WithHTTPClient(h *http.Client) Option { return func(c *Client) error { c.http = h; return nil } }

// WithDEKCacheTTL sets the in-memory DEK cache lifetime (0 disables it).
func WithDEKCacheTTL(d time.Duration) Option { return func(c *Client) error { c.ttl = d; return nil } }

// WithDEKCacheMaxUses drops a cached DEK after n cache hits (0 = no limit). Default 100000 (EG-13).
func WithDEKCacheMaxUses(n int) Option { return func(c *Client) error { c.max = n; return nil } }

// New builds a client.
func New(baseURL string, opts ...Option) (*Client, error) {
	c := &Client{
		base:  strings.TrimRight(baseURL, "/"),
		http:  &http.Client{Timeout: 5 * time.Second},
		ttl:   5 * time.Minute,
		max:   100000,
		cache: map[string]cached{},
	}
	for _, o := range opts {
		if err := o(c); err != nil {
			return nil, err
		}
	}
	if c.base == "" {
		return nil, errors.New("encryptoglyph: base URL required")
	}
	if !strings.HasPrefix(c.token, "egs_") {
		return nil, errors.New("encryptoglyph: service token must start with egs_")
	}
	return c, nil
}

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body *bytes.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	} else {
		body = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return &Error{Status: 0, Msg: "encryptoglyph unreachable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&e)
		if e.Error == "" {
			e.Error = "error"
		}
		return &Error{Status: resp.StatusCode, Msg: e.Error}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

type dkResp struct {
	KeyID      string `json:"key_id"`
	Kid        string `json:"kid"`
	DEK        string `json:"dek_b64"`
	WrappedDEK string `json:"wrapped_dek"`
}

func cacheKey(keyID, wrapped string, c Context) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%d", keyID, wrapped, c.Table, c.RecordID, c.Field, c.SchemaVersion)
}

func (c *Client) remember(k string, dek []byte) {
	if c.ttl <= 0 {
		return
	}
	c.mu.Lock()
	c.cache[k] = cached{dek: append([]byte(nil), dek...), until: time.Now().Add(c.ttl)}
	c.mu.Unlock()
}

// EnsureKey returns the key, creating it when missing (needs keys:create).
func (c *Client) EnsureKey(ctx context.Context, keyID, tenant, purpose string) error {
	err := c.call(ctx, http.MethodGet, "/v2/keys/"+keyID, nil, nil)
	var e *Error
	if err == nil {
		return nil
	}
	if !errors.As(err, &e) || e.Status != 404 {
		return err
	}
	err = c.call(ctx, http.MethodPost, "/v2/keys", map[string]any{"key_id": keyID, "tenant": tenant, "purpose": purpose}, nil)
	if errors.As(err, &e) && e.Status == 409 {
		return nil
	}
	return err
}

// DataKey asks for a fresh 32-byte DEK and its wrapped form.
func (c *Client) DataKey(ctx context.Context, keyID string, rc Context) (*DataKey, error) {
	rc = rc.norm()
	var out dkResp
	if err := c.call(ctx, http.MethodPost, "/v2/datakey", map[string]any{"key_id": keyID, "context": rc}, &out); err != nil {
		return nil, err
	}
	dek, err := base64.StdEncoding.DecodeString(out.DEK)
	if err != nil || len(dek) != 32 {
		return nil, errors.New("encryptoglyph: bad data key")
	}
	c.remember(cacheKey(keyID, out.WrappedDEK, rc), dek)
	return &DataKey{KeyID: out.KeyID, Kid: out.Kid, DEK: dek, WrappedDEK: out.WrappedDEK}, nil
}

// DecryptDataKey unwraps a stored wrapped DEK (served from cache when fresh).
func (c *Client) DecryptDataKey(ctx context.Context, keyID, wrapped string, rc Context) ([]byte, error) {
	rc = rc.norm()
	k := cacheKey(keyID, wrapped, rc)
	c.mu.Lock()
	hit, ok := c.cache[k]
	if ok && time.Now().Before(hit.until) && (c.max <= 0 || hit.uses < c.max) {
		hit.uses++
		c.cache[k] = hit
		c.mu.Unlock()
		return append([]byte(nil), hit.dek...), nil
	}
	delete(c.cache, k)
	c.mu.Unlock()
	var out dkResp
	err := c.call(ctx, http.MethodPost, "/v2/datakey/decrypt",
		map[string]any{"key_id": keyID, "wrapped_dek": wrapped, "context": rc}, &out)
	if err != nil {
		return nil, err
	}
	dek, err := base64.StdEncoding.DecodeString(out.DEK)
	if err != nil || len(dek) != 32 {
		return nil, errors.New("encryptoglyph: bad data key")
	}
	c.remember(k, dek)
	return dek, nil
}

// Wrap seals a small secret (<= 64 KiB) and returns base64 ciphertext.
func (c *Client) Wrap(ctx context.Context, keyID string, plaintext []byte, rc Context) (string, error) {
	var out struct {
		CT string `json:"ciphertext_b64"`
	}
	err := c.call(ctx, http.MethodPost, "/v2/wrap", map[string]any{
		"key_id": keyID, "plaintext_b64": base64.StdEncoding.EncodeToString(plaintext), "context": rc.norm()}, &out)
	return out.CT, err
}

// Unwrap opens a ciphertext from Wrap; needsRewrap is true after a rotation.
func (c *Client) Unwrap(ctx context.Context, keyID, ciphertext string, rc Context) (plaintext []byte, needsRewrap bool, err error) {
	var out struct {
		PT          string `json:"plaintext_b64"`
		NeedsRewrap bool   `json:"needs_rewrap"`
	}
	if err = c.call(ctx, http.MethodPost, "/v2/unwrap", map[string]any{
		"key_id": keyID, "ciphertext_b64": ciphertext, "context": rc.norm()}, &out); err != nil {
		return nil, false, err
	}
	plaintext, err = base64.StdEncoding.DecodeString(out.PT)
	return plaintext, out.NeedsRewrap, err
}
