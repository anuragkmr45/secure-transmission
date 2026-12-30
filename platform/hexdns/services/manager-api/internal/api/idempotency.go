package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/store"
)

const (
	idempotencyReplayScope     = "manager-api-http-v1"
	idempotencyReplayRetention = 24 * time.Hour
)

type idempotencyReplayResponseWriter struct {
	http.ResponseWriter
	statusCode int
	body       bytes.Buffer
	wrote      bool
}

func (w *idempotencyReplayResponseWriter) WriteHeader(statusCode int) {
	if w.wrote {
		return
	}
	w.statusCode = statusCode
	w.wrote = true
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *idempotencyReplayResponseWriter) Write(data []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	w.body.Write(data)
	return w.ResponseWriter.Write(data)
}

func (s *Server) idempotencyReplayMiddleware(w http.ResponseWriter, r *http.Request, next http.Handler) bool {
	if !idempotencyReplayCandidate(r) {
		return false
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	body := []byte{}
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(r.Body)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "REQUEST_BODY_INVALID", "could not read request body")
			return true
		}
		_ = r.Body.Close()
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	requestHash := idempotencyRequestHash(r, body)
	principalHash := idempotencyPrincipalHash(r)
	path := idempotencyReplayPath(r)

	replay, err := s.store.GetIdempotencyReplay(r.Context(), idempotencyReplayScope, idempotencyKey)
	switch {
	case err == nil:
		if !idempotencyReplayMatches(replay, r.Method, path, requestHash, principalHash) {
			writeError(w, r, http.StatusConflict, "IDEMPOTENCY_KEY_CONFLICT", "Idempotency-Key was already used for a different mutation request")
			return true
		}
		w.Header().Set("Content-Type", replay.ContentType)
		w.Header().Set("Idempotency-Replayed", "true")
		w.WriteHeader(replay.StatusCode)
		_, _ = w.Write(replay.ResponseBody)
		return true
	case !errors.Is(err, store.ErrNotFound):
		s.logger.Error("idempotency replay lookup failed", "request_id", requestID(r), "error", safeAuditMessage(err.Error()))
		writeError(w, r, http.StatusInternalServerError, "IDEMPOTENCY_REPLAY_LOOKUP_FAILED", "could not inspect idempotency replay state")
		return true
	}

	capture := &idempotencyReplayResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
	next.ServeHTTP(capture, r)
	if capture.statusCode < http.StatusOK || capture.statusCode >= http.StatusMultipleChoices {
		return true
	}
	retained, retainErr := s.store.RetainIdempotencyReplay(r.Context(), store.IdempotencyReplayRetain{
		Scope:          idempotencyReplayScope,
		IdempotencyKey: idempotencyKey,
		RequestHash:    requestHash,
		PrincipalHash:  principalHash,
		Method:         r.Method,
		Path:           path,
		StatusCode:     capture.statusCode,
		ContentType:    capture.Header().Get("Content-Type"),
		ResponseBody:   capture.body.Bytes(),
		RetentionUntil: time.Now().UTC().Add(idempotencyReplayRetention),
	})
	if retainErr != nil {
		s.logger.Error("idempotency replay retention failed", "request_id", requestID(r), "error", safeAuditMessage(retainErr.Error()))
		return true
	}
	if !idempotencyReplayMatches(retained, r.Method, path, requestHash, principalHash) {
		s.logger.Error("idempotency replay retention conflict after mutation", "request_id", requestID(r), "idempotency_key", idempotencyKey)
	}
	return true
}

func idempotencyReplayCandidate(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return false
	}
	if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
		return false
	}
	if idempotencyReplayExcludedPath(r.URL.Path) {
		return false
	}
	values := r.Header.Values("Idempotency-Key")
	return len(values) == 1 && validIdempotencyReplayKey(values[0])
}

func idempotencyReplayExcludedPath(path string) bool {
	for _, prefix := range []string{
		"/api/v1/agent/",
		"/api/v1/auth/api-tokens",
		"/api/v1/backups",
		"/api/v1/change-requests/",
		"/api/v1/integrations/acme-dns01/",
		"/api/v1/integrations/hexshield/",
		"/api/v1/nodes/enrollment-tokens",
		"/api/v1/restores",
		"/api/v1/security/mfa/totp/enroll",
		"/api/v1/support-bundles",
		"/api/v1/topology/tsig-keys",
	} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return strings.Contains(path, "/change-sets") ||
		strings.Contains(path, "/dnssec/") ||
		strings.Contains(path, "/provider-mutations")
}

func validIdempotencyReplayKey(value string) bool {
	length := len([]rune(value))
	if value == "" || value != strings.TrimSpace(value) || length < 8 || length > 512 || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func idempotencyRequestHash(r *http.Request, body []byte) string {
	h := sha256.New()
	h.Write([]byte(r.Method))
	h.Write([]byte{0})
	h.Write([]byte(idempotencyReplayPath(r)))
	h.Write([]byte{0})
	h.Write([]byte(r.URL.RawQuery))
	h.Write([]byte{0})
	h.Write([]byte(r.Header.Get("Content-Type")))
	h.Write([]byte{0})
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func idempotencyPrincipalHash(r *http.Request) string {
	h := sha256.New()
	h.Write([]byte(strings.Join(r.Header.Values("Authorization"), "\n")))
	h.Write([]byte{0})
	h.Write([]byte(r.Header.Get("Cookie")))
	return hex.EncodeToString(h.Sum(nil))
}

func idempotencyReplayPath(r *http.Request) string {
	if r.URL == nil {
		return ""
	}
	return r.URL.EscapedPath()
}

func idempotencyReplayMatches(replay store.IdempotencyReplay, method string, path string, requestHash string, principalHash string) bool {
	return replay.Method == method &&
		replay.Path == path &&
		replay.RequestHash == requestHash &&
		replay.PrincipalHash == principalHash
}
