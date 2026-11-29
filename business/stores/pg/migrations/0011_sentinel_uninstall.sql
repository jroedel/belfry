-- When a person asked a sentinel to uninstall itself (docs/05, "Commands").
-- belfry sends it sentinel.uninstall until it answers, and retires it then;
-- who asked is in the audit log.

ALTER TABLE sentinel ADD COLUMN uninstall_requested_at timestamptz;
