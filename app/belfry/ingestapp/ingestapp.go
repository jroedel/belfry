// Package ingestapp is the sentinel protocol's HTTP side (docs/05):
// enrolment, belfry's clock, and the batches sentinels send.
//
// It sits on a chain of its own, apart from the console's. A sentinel is no
// browser: it has no session and no Origin, and its batches are larger than
// any form. What stands in for the console's gates is the signature, which
// is checked on the body as it arrived, before it is decompressed or
// parsed.
package ingestapp

import (
	"bytes"
	"compress/gzip"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/web"
)

// Limits on what a sentinel may send.
const (
	// maxEnrol caps an enrolment request, which is a code and two keys.
	maxEnrol = 16 << 10

	// maxBatch caps a batch as sent (gzip, usually), and maxBatchJSON caps
	// it once decompressed, so a small body can't unpack into a large one.
	// A minute of a passive sentinel is tens of kilobytes; a backlog after
	// a day offline is sent in many batches, not one.
	maxBatch     = 1 << 20
	maxBatchJSON = 16 << 20
)

// enrolRate is how often one source may try a code: five at once, then one
// a minute (docs/05: "five failures from one source slow it down").
var enrolRate = web.Rate{Burst: 5, Every: time.Minute}

// Config is what the protocol's routes need.
type Config struct {
	Log       *slog.Logger
	Sentinels *sentinelbus.Business

	// Stopping closes when belfry is told to stop. A held request for
	// commands is answered then, with nothing: left to run out it outlasts
	// the shutdown's grace, which makes every deploy wait the grace out and
	// then cut the request, and a sentinel cut short asks to be held for
	// less from then on. nil never closes.
	Stopping <-chan struct{}

	// Now is the clock; time.Now outside tests.
	Now func() time.Time
}

type app struct{ Config }

// Routes adds the protocol's routes to mux.
func Routes(mux *http.ServeMux, cfg Config) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	a := app{cfg}

	throttle := web.Throttle(web.Throttling{
		Rate: enrolRate,
		Key:  func(r *http.Request) string { return web.IPBucket(web.ClientIP(r, true)) },
		Log:  cfg.Log,
	})

	mux.Handle("POST "+wire.PathEnrol, throttle(http.HandlerFunc(a.enrol)))
	mux.HandleFunc("GET "+wire.PathTime, a.time)
	mux.HandleFunc("GET "+wire.Path204, noContent)
	mux.HandleFunc("POST "+wire.PathBatch, a.batch)
	mux.HandleFunc("GET "+wire.PathCommands, a.commands)
	mux.HandleFunc("POST "+wire.PathAck, a.ack)
	mux.HandleFunc("POST "+wire.PathRetire, a.goodbye)
}

// answer writes v as JSON.
func answer(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "the answer could not be written", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(body)
}

func problem(w http.ResponseWriter, status int, msg string) {
	answer(w, status, wire.Problem{Message: msg})
}

func (a app) fail(w http.ResponseWriter, r *http.Request, doing string, err error) {
	a.Log.Error(doing, "id", web.RequestIDFrom(r.Context()), "err", err)
	problem(w, http.StatusInternalServerError, "belfry failed to do that. It will work if the sentinel tries again later.")
}

// readBody reads at most limit bytes, and reports false, having answered,
// when there were more.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		problem(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("The body is larger than belfry takes (%d bytes). Send less at a time.", limit))
		return nil, false
	}
	return body, true
}

func (a app) enrol(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, maxEnrol)
	if !ok {
		return
	}

	var req wire.EnrolRequest
	if err := json.Unmarshal(body, &req); err != nil {
		problem(w, http.StatusBadRequest, "The enrolment request is not valid JSON.")
		return
	}

	s, ans, err := a.Sentinels.Enrol(r.Context(), a.Now(), req)
	switch {
	case errors.Is(err, sentinelbus.ErrCode):
		a.Log.Warn("an enrolment code was refused", "id", web.RequestIDFrom(r.Context()), "source", web.ClientIP(r, true))
		problem(w, http.StatusForbidden, "That enrolment code is not valid. Codes work once, for 30 minutes; ask a site admin for a new one.")
		return
	case errors.Is(err, sentinelbus.ErrNameTaken):
		problem(w, http.StatusConflict, "A sentinel at this site already has this code's name. Ask a site admin for a code with another name.")
		return
	case errors.Is(err, sentinelbus.ErrInvalid):
		problem(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		a.fail(w, r, "enrolling", err)
		return
	}

	a.Log.Info("a sentinel enrolled", "sentinel", s.ID.String(), "site", s.SiteID.String(), "name", s.Name)
	answer(w, http.StatusCreated, ans)
}

// noContent is the HTTP probe's target (docs/04). It answers anyone, signed
// or not, because what it measures is the path to belfry, and the probe
// must look like any other request on it.
func noContent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (a app) time(w http.ResponseWriter, r *http.Request) {
	answer(w, http.StatusOK, wire.TimeAnswer{Time: a.Now().UTC()})
}

func (a app) batch(w http.ResponseWriter, r *http.Request) {
	now := a.Now()

	raw, ok := readBody(w, r, maxBatch)
	if !ok {
		return
	}

	s, ok := a.authenticate(w, r, now, raw)
	if !ok {
		return
	}

	body, err := decode(r.Header.Get("Content-Encoding"), raw)
	if err != nil {
		problem(w, http.StatusBadRequest, err.Error())
		return
	}

	var batch wire.Batch
	if err := json.Unmarshal(body, &batch); err != nil {
		problem(w, http.StatusBadRequest, "The batch is not valid JSON.")
		return
	}

	res, err := a.Sentinels.Ingest(r.Context(), now, s, batch)
	switch {
	case errors.Is(err, sentinelbus.ErrProtocol):
		problem(w, http.StatusUpgradeRequired, fmt.Sprintf("This sentinel speaks protocol %d, which belfry no longer takes. Update the sentinel.", batch.Protocol))
		return
	case errors.Is(err, sentinelbus.ErrInvalid):
		problem(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		a.fail(w, r, "storing a batch", err)
		return
	}

	if res.Dropped > 0 {
		a.Log.Warn("a batch had items belfry can't keep", "sentinel", s.ID.String(), "dropped", res.Dropped)
	}

	answer(w, http.StatusOK, wire.BatchAnswer{Stored: res.Stored, Time: now.UTC()})
}

// authenticate checks the request's signature over raw, the body as it
// arrived, and reports false, having answered, when it isn't good.
func (a app) authenticate(w http.ResponseWriter, r *http.Request, now time.Time, raw []byte) (sentinelbus.Sentinel, bool) {
	s, err := a.Sentinels.Authenticate(r.Context(), now, r.Header.Get("Authorization"), r.Method, r.URL.RequestURI(), raw)
	switch {
	case errors.Is(err, sentinelbus.ErrUnauthorized):
		a.Log.Warn("a sentinel request was refused", "id", web.RequestIDFrom(r.Context()), "source", web.ClientIP(r, true), "why", err)
		w.Header().Set("WWW-Authenticate", wire.AuthScheme)
		problem(w, http.StatusUnauthorized, "belfry doesn't know this sentinel, or its signature or clock is wrong. Check the time, or enrol it again.")
		return s, false
	case errors.Is(err, sentinelbus.ErrRetired):
		// Gone, not unauthorized: the sentinel stops for good on this
		// answer instead of retrying (docs/05, "Retiring").
		problem(w, http.StatusGone, wire.RetiredMessage)
		return s, false
	case err != nil:
		a.fail(w, r, "checking a sentinel", err)
		return s, false
	}
	return s, true
}

// decode undoes the body's Content-Encoding: none, or gzip.
func decode(encoding string, raw []byte) ([]byte, error) {
	switch encoding {
	case "", "identity":
		return raw, nil
	case "gzip":
	default:
		return nil, fmt.Errorf("belfry takes a batch plain or gzipped, not %q", encoding)
	}

	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("the batch says it is gzipped, but isn't")
	}
	defer zr.Close()

	body, err := io.ReadAll(io.LimitReader(zr, maxBatchJSON+1))
	switch {
	case err != nil:
		return nil, errors.New("the gzipped batch is damaged")
	case len(body) > maxBatchJSON:
		return nil, fmt.Errorf("the batch unpacks to more than belfry takes (%d bytes). Send less at a time", maxBatchJSON)
	}

	return body, nil
}
