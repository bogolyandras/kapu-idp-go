-- Automation authenticates with the client_credentials grant instead of
-- long-lived admin keys (see the roadmap in AGENTS.md).
DROP TABLE admin_keys;
