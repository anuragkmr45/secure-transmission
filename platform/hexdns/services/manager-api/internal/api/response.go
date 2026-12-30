package api

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const maxRequestIDRunes = 128

type responseEnvelope struct {
	Data   any        `json:"data"`
	Meta   meta       `json:"meta"`
	Errors []apiError `json:"errors"`
}

type meta struct {
	RequestID string `json:"requestId"`
	Timestamp string `json:"timestamp"`
}

type apiError struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Field    string `json:"field,omitempty"`
	Severity string `json:"severity"`
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(responseEnvelope{
		Data: data,
		Meta: meta{
			RequestID: requestID(r),
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		},
		Errors: []apiError{},
	})
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code string, message string) {
	writeFieldError(w, r, status, code, message, "")
}

func writeErrorData(w http.ResponseWriter, r *http.Request, status int, data any, code string, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(responseEnvelope{
		Data: data,
		Meta: meta{
			RequestID: requestID(r),
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		},
		Errors: []apiError{{
			Code:     code,
			Message:  message,
			Severity: "error",
		}},
	})
}

func writeFieldError(w http.ResponseWriter, r *http.Request, status int, code string, message string, field string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(responseEnvelope{
		Data: nil,
		Meta: meta{
			RequestID: requestID(r),
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		},
		Errors: []apiError{{
			Code:     code,
			Message:  message,
			Field:    field,
			Severity: "error",
		}},
	})
}

func requestID(r *http.Request) string {
	values := r.Header.Values("X-Request-ID")
	if len(values) == 1 && validRequestID(values[0]) {
		return values[0]
	}

	id, err := newUUID()
	if err != nil {
		return time.Now().UTC().Format("20060102150405.000000000")
	}
	return id
}

func validRequestID(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || utf8.RuneCountInString(value) > maxRequestIDRunes {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func newUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	const hex = "0123456789abcdef"
	out := make([]byte, 36)
	j := 0
	for i, v := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out[j] = '-'
			j++
		}
		out[j] = hex[v>>4]
		out[j+1] = hex[v&0x0f]
		j += 2
	}
	return string(out), nil
}
