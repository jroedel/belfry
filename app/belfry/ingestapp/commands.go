package ingestapp

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
)

// maxAck caps an acknowledgement: a hundred short answers.
const maxAck = 64 << 10

// commands answers GET /v1/sentinel/commands?wait=N (docs/05, "Commands"):
// at once when there are commands, otherwise after up to N seconds, or as
// soon as one appears. wait=0, which a sentinel on the fallback path sends,
// answers at once, and so does a belfry that is stopping.
func (a app) commands(w http.ResponseWriter, r *http.Request) {
	now := a.Now()

	s, ok := a.authenticate(w, r, now, nil)
	if !ok {
		return
	}

	wait := 0
	if v := r.URL.Query().Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			problem(w, http.StatusBadRequest, "wait is a number of seconds.")
			return
		}
		wait = min(n, wire.MaxWait)
	}

	changed := a.Sentinels.Changed(s.SiteID)

	cmds, err := a.Sentinels.Commands(r.Context(), s)
	if err != nil {
		a.fail(w, r, "reading a sentinel's commands", err)
		return
	}

	if len(cmds) == 0 && wait > 0 {
		// The server's write timeout is shorter than a long poll; this
		// request alone gets the time it asked for, and a little more to
		// answer in.
		limit := time.Duration(wait) * time.Second
		http.NewResponseController(w).SetWriteDeadline(time.Now().Add(limit + 10*time.Second))

		timer := time.NewTimer(limit)
		defer timer.Stop()

		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
		case <-a.Stopping:
		case <-changed:
			if cmds, err = a.Sentinels.Commands(r.Context(), s); err != nil {
				a.fail(w, r, "reading a sentinel's commands", err)
				return
			}
		}
	}

	answer(w, http.StatusOK, wire.CommandsAnswer{Commands: cmds})
}

// ack takes a sentinel's answers to its commands, POST /v1/sentinel/ack.
func (a app) ack(w http.ResponseWriter, r *http.Request) {
	now := a.Now()

	raw, ok := readBody(w, r, maxAck)
	if !ok {
		return
	}

	s, ok := a.authenticate(w, r, now, raw)
	if !ok {
		return
	}

	var req wire.AckRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		problem(w, http.StatusBadRequest, "The acknowledgement is not valid JSON.")
		return
	}

	err := a.Sentinels.Ack(r.Context(), now, s, req.Acks)
	switch {
	case errors.Is(err, sentinelbus.ErrInvalid):
		problem(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		a.fail(w, r, "recording a sentinel's answers", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// goodbye retires the sentinel that asks, POST /v1/sentinel/retire: it is
// being uninstalled on its machine. Asked again by a sentinel already
// retired, the answer is 410, which the sentinel takes as done.
func (a app) goodbye(w http.ResponseWriter, r *http.Request) {
	now := a.Now()

	raw, ok := readBody(w, r, maxAck)
	if !ok {
		return
	}
	s, ok := a.authenticate(w, r, now, raw)
	if !ok {
		return
	}

	if err := a.Sentinels.Goodbye(r.Context(), now, s); err != nil {
		a.fail(w, r, "retiring a sentinel at its word", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
