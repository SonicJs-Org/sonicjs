-- Migration 0010: when an account was last switched on, in milliseconds.
--
-- Sessions and bearer tokens issued before this time are refused, so reactivating a user never
-- brings back access from before they were deactivated. NULL (every existing row) means no limit.
ALTER TABLE auth_user ADD COLUMN access_valid_after INTEGER;
