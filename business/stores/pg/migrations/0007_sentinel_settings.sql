-- The settings version each sentinel last acknowledged (docs/05,
-- "Commands"). belfry compares it with the site's current one to know
-- whether the sentinel needs a settings.update, so a sentinel that was
-- off when its site's settings changed gets them when it is back. Empty
-- for sentinels enrolled before this column: they get one at once.

ALTER TABLE sentinel ADD COLUMN settings_version text NOT NULL DEFAULT '';
