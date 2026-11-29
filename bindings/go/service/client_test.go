package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const tok = "egs_0123456789abcdef_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func fake(t *testing.T, calls *int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"credentials required"}`))
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		dek := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
		switch r.URL.Path {
		case "/v2/datakey", "/v2/datakey/decrypt":
			ctx := in["context"].(map[string]any)
			if ctx["table"] != "seal" || ctx["record_id"] != "-" {
				t.Errorf("context not normalised: %v", ctx)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"key_id": "portkyl/seal", "kid": "portkyl.seal.v1", "dek_b64": dek, "wrapped_dek": "V1JBUA=="})
		case "/v2/keys/portkyl/seal":
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"key not found"}`))
		case "/v2/keys":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{}`))
		case "/v2/wrap":
			if in["key_id"] != "portkyl/seal" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"not allowed for this key"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ciphertext_b64":"Q1Q="}`))
		case "/v2/unwrap":
			_, _ = w.Write([]byte(`{"plaintext_b64":"aGk=","needs_rewrap":true}`))
		default:
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":"not allowed for this key"}`))
		}
	}))
}

func TestDataKeyCacheAndErrors(t *testing.T) {
	calls := 0
	srv := fake(t, &calls)
	defer srv.Close()
	c, err := New(srv.URL, WithToken(tok))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.EnsureKey(ctx, "portkyl/seal", "portkyl", "seal"); err != nil {
		t.Fatal(err)
	}
	dk, err := c.DataKey(ctx, "portkyl/seal", Context{Table: "seal"})
	if err != nil || len(dk.DEK) != 32 {
		t.Fatal(err)
	}
	before := calls
	dek, err := c.DecryptDataKey(ctx, "portkyl/seal", dk.WrappedDEK, Context{Table: "seal"})
	if err != nil || string(dek) != string(dk.DEK) || calls != before {
		t.Fatalf("expected cache hit: %v calls=%d before=%d", err, calls, before)
	}
	ct, err := c.Wrap(ctx, "portkyl/seal", []byte("x"), Context{Table: "seal"})
	if err != nil || ct == "" {
		t.Fatal(err)
	}
	pt, stale, err := c.Unwrap(ctx, "portkyl/seal", ct, Context{Table: "seal"})
	if err != nil || string(pt) != "hi" || !stale {
		t.Fatal(err)
	}
	_, err = c.Wrap(ctx, "gitgoat/tokens", []byte("x"), Context{})
	var e *Error
	if !errors.As(err, &e) || e.Status != 403 {
		t.Fatalf("want 403, got %v", err)
	}
	if _, err := New(srv.URL, WithToken("egt_console")); err == nil {
		t.Fatal("non-service token accepted")
	}
	bad, _ := New("http://127.0.0.1:9", WithToken(tok))
	if _, err := bad.DataKey(ctx, "portkyl/seal", Context{Table: "seal"}); !errors.As(err, &e) || e.Status != 0 {
		t.Fatalf("want unreachable, got %v", err)
	}
}
