-- Backend account of the proxy in the compose test stack (test credentials).
-- Schema-level privileges on the application schemas only: every proxy client
-- acts with this account, so it holds no global or administrative privilege.
-- REQUIRE SSL: MySQL itself refuses this account without TLS.
CREATE USER 'hushproxy'@'%' IDENTIFIED BY 'hushproxy-test-backend' REQUIRE SSL;
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES ON `hushtest`.* TO 'hushproxy'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES ON `hushreview`.* TO 'hushproxy'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES ON `hushlaravel`.* TO 'hushproxy'@'%';
-- Gate 6 (key rotation) works in a schema of its own.
CREATE DATABASE IF NOT EXISTS `hushrotate`;
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES ON `hushrotate`.* TO 'hushproxy'@'%';
