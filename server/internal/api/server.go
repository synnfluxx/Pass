package api

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pass-sync/internal/store"
)

const (
	HeaderKeyEpoch = "X-Key-Epoch"
	MaxBodyBytes   = store.MaxVaultBytes
)

type Config struct {
	Logger        *slog.Logger
	TrustProxy    bool
	RatePerMinute float64
	RateBurst     int
	AuthFailRPM   float64
	AuthFailBurst int
}

type Server struct {
	store           *store.Store
	logger          *slog.Logger
	trustProxy      bool
	reqLimiter      *RateLimiter
	authFailLimiter *RateLimiter
	mux             *http.ServeMux
}

func NewServer(st *store.Store, cfg Config) *Server {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.RatePerMinute == 0 {
		cfg.RatePerMinute = 60
	}
	if cfg.RateBurst == 0 {
		cfg.RateBurst = 20
	}
	if cfg.AuthFailRPM == 0 {
		cfg.AuthFailRPM = 10
	}
	if cfg.AuthFailBurst == 0 {
		cfg.AuthFailBurst = 5
	}

	s := &Server{
		store:           st,
		logger:          logger,
		trustProxy:      cfg.TrustProxy,
		reqLimiter:      NewRateLimiter(cfg.RatePerMinute, cfg.RateBurst),
		authFailLimiter: NewRateLimiter(cfg.AuthFailRPM, cfg.AuthFailBurst),
		mux:             http.NewServeMux(),
	}

	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/vault", s.handleGetVault)
	s.mux.HandleFunc("PUT /v1/vault", s.handlePutVault)

	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")

	ip := clientIP(r, s.trustProxy)
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

	if r.URL.Path != "/healthz" && !s.reqLimiter.Allow(ip) {
		rec.Header().Set("Retry-After", "10")
		http.Error(rec, "rate limit exceeded", http.StatusTooManyRequests)
		s.logRequest(r, rec.status, "", rec.bytes, time.Since(start))
		return
	}

	s.mux.ServeHTTP(rec, r)
	s.logRequest(r, rec.status, rec.deviceID, rec.bytes, time.Since(start))
}

func (s *Server) logRequest(r *http.Request, status int, deviceID string, respBytes int, dur time.Duration) {
	// Never log Authorization headers, raw tokens, or request/response bodies.
	s.logger.Info("http_request",
		"method", r.Method,
		"path", r.URL.Path,
		"status", status,
		"device_id", deviceID,
		"resp_bytes", respBytes,
		"duration_ms", dur.Milliseconds(),
	)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (store.Device, bool) {
	ip := clientIP(r, s.trustProxy)
	authHeader := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		if !s.authFailLimiter.Allow(ip) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
			return store.Device{}, false
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="pass-sync"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return store.Device{}, false
	}
	token := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
	device, err := s.store.AuthenticateToken(r.Context(), token)
	if err != nil {
		if errors.Is(err, store.ErrInvalidToken) {
			if !s.authFailLimiter.Allow(ip) {
				w.Header().Set("Retry-After", "60")
				http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
				return store.Device{}, false
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="pass-sync"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return store.Device{}, false
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return store.Device{}, false
	}

	if rec, ok := w.(*statusRecorder); ok {
		rec.deviceID = device.ID
	}
	return device, true
}

func (s *Server) handleGetVault(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticate(w, r); !ok {
		return
	}

	rec, err := s.store.GetCurrentVault(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "vault not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("ETag", rec.ETag)
	w.Header().Set(HeaderKeyEpoch, strconv.FormatUint(rec.KeyEpoch, 10))

	if inm := store.NormalizeETag(r.Header.Get("If-None-Match")); inm != "" && inm == rec.ETag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(rec.Blob)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(rec.Blob)
}

func (s *Server) handlePutVault(w http.ResponseWriter, r *http.Request) {
	device, ok := s.authenticate(w, r)
	if !ok {
		return
	}

	ifMatch := store.NormalizeETag(r.Header.Get("If-Match"))
	ifNoneMatch := store.NormalizeETag(r.Header.Get("If-None-Match"))

	var cond store.PutCondition
	switch {
	case ifMatch != "" && ifNoneMatch != "":
		http.Error(w, "specify only one of If-Match or If-None-Match", http.StatusPreconditionRequired)
		return
	case ifNoneMatch == "*":
		cond.IfNoneMatchStar = true
	case ifMatch != "":
		cond.IfMatch = ifMatch
	default:
		http.Error(w, "If-Match or If-None-Match: * is required", http.StatusPreconditionRequired)
		return
	}

	epochRaw := strings.TrimSpace(r.Header.Get(HeaderKeyEpoch))
	if epochRaw == "" {
		http.Error(w, "X-Key-Epoch header is required", http.StatusBadRequest)
		return
	}
	keyEpoch, err := strconv.ParseUint(epochRaw, 10, 64)
	if err != nil {
		http.Error(w, "invalid X-Key-Epoch header", http.StatusBadRequest)
		return
	}

	if r.ContentLength > MaxBodyBytes {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	blob, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "incomplete or unreadable request body", http.StatusBadRequest)
		return
	}
	if len(blob) == 0 {
		http.Error(w, "empty vault payload", http.StatusBadRequest)
		return
	}

	saved, err := s.store.PutVault(r.Context(), device.ID, keyEpoch, blob, cond)
	if err != nil {
		var conflict *store.PutConflictError
		if errors.As(err, &conflict) {
			if conflict.Current != nil {
				w.Header().Set("ETag", conflict.Current.ETag)
				w.Header().Set(HeaderKeyEpoch, strconv.FormatUint(conflict.Current.KeyEpoch, 10))
			}
			if errors.Is(conflict.Err, store.ErrKeyEpochConflict) {
				http.Error(w, "key epoch is older than current server epoch", http.StatusConflict)
				return
			}
			http.Error(w, "precondition failed", http.StatusPreconditionFailed)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("ETag", saved.ETag)
	w.Header().Set(HeaderKeyEpoch, strconv.FormatUint(saved.KeyEpoch, 10))
	w.WriteHeader(http.StatusOK)
}

type statusRecorder struct {
	http.ResponseWriter
	status   int
	bytes    int
	deviceID string
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	n, err := r.ResponseWriter.Write(p)
	r.bytes += n
	return n, err
}
