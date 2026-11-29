package authhttp

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/http"
)

// Codec decodes request bodies and encodes responses.
type Codec interface {
	// Decode reads the body of r into v.
	Decode(r *http.Request, v any) error
	// Encode writes v as the response with the given status.
	Encode(w http.ResponseWriter, r *http.Request, status int, v any)
}

// DefaultMaxBodyBytes is the largest request body JSON accepts by default.
const DefaultMaxBodyBytes = 64 << 10

// JSON encodes bodies as JSON. Requests must have the media type
// application/json, which browsers cannot send to another origin without
// its consent. Duplicate object members are rejected; unknown members are
// ignored.
type JSON struct {
	// MaxBodyBytes limits request bodies. The default is
	// DefaultMaxBodyBytes.
	MaxBodyBytes int64
}

var errContentType = errors.New("authhttp: content type is not application/json")

func (j JSON) Decode(r *http.Request, v any) error {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return errContentType
	}
	limit := j.MaxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}
	body := http.MaxBytesReader(nil, r.Body, limit)
	if err := json.UnmarshalRead(body, v); err != nil {
		return fmt.Errorf("authhttp: decoding request: %w", err)
	}
	return nil
}

func (JSON) Encode(w http.ResponseWriter, _ *http.Request, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}
