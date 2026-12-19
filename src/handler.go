package main

import (
	"crypto/subtle"
	"io"
	"log/slog"
	"net/http"
)

const maxBody = 8192

// newMux wires the documented contract:
//
//	GET  /healthz           -> ok | unavailable
//	POST /change/<token>    -> form user/curpass/newpass
//
// Go's method-aware patterns give 405 for a GET on the change path and 404
// for unknown paths for free.
func newMux(b *bridge) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if b.healthy() {
			writeText(w, http.StatusOK, "ok")
		} else {
			writeText(w, http.StatusServiceUnavailable, "unavailable")
		}
	})
	mux.HandleFunc("POST /change/{token}", func(w http.ResponseWriter, r *http.Request) {
		handleChange(b, w, r)
	})
	return mux
}

func handleChange(b *bridge, w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.PathValue("token")), []byte(b.cfg.token)) != 1 {
		slog.Warn("change rejected: bad token", "remote", r.RemoteAddr)
		writeText(w, http.StatusForbidden, "forbidden")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		writeText(w, http.StatusBadRequest, "bad request")
		return
	}
	user, curpass, newpass := r.FormValue("user"), r.FormValue("curpass"), r.FormValue("newpass")
	if user == "" || curpass == "" || newpass == "" {
		writeText(w, http.StatusBadRequest, "bad request")
		return
	}

	code, body := b.change(user, curpass, newpass)
	// Log the fact and the outcome only - never any password.
	slog.Info("change", "user", user, "code", code, "result", body)
	writeText(w, code, body)
}

func writeText(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}
