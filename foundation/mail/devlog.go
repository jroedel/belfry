package mail

import (
	"context"
	"log/slog"
)

// LogSender writes each message to the log instead of sending it. It is for
// a developer's machine, where there is no relay: the sign-in code appears in
// the terminal. cmd/belfry refuses it unless the public address is this
// machine, so it can never stand in for a relay in production.
type LogSender struct {
	Log *slog.Logger
}

// Send logs m.
func (s LogSender) Send(_ context.Context, m Message) error {
	s.Log.Info("mail not sent: no [mail] relay is configured, so here it is",
		"to", m.To, "subject", m.Subject, "text", m.Text)
	return nil
}
