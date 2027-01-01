-- Re-store the entrypoint-created appuser password as MD5.
--
-- Why this file exists: the image entrypoint creates POSTGRES_USER on a
-- temporary server that does not see the main server's
-- `-c password_encryption=md5` command option, so without this script the
-- password lands as SCRAM-SHA-256 and PgBouncer (holding only the MD5
-- hash) cannot answer the server's SCRAM challenge. This runs once, on
-- first init of an empty data directory (docker-entrypoint-initdb.d).
SET password_encryption = 'md5';
ALTER ROLE appuser PASSWORD 'example-app-pw';
