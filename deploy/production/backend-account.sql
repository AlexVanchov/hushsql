-- Least-privilege backend account for the proxy. Run it as a MySQL administrator after replacing
-- CHANGE_ME, the host pattern and the schema name; repeat the GRANT for every application schema.
--
-- Every proxy client acts through this one account, so it gets schema-level data and DDL
-- privileges on the application schemas and nothing else. The server reads SHOW GRANTS at start
-- and refuses to run with any global or administrative privilege, a role, GRANT OPTION, or a
-- grant that reaches mysql, sys, performance_schema or information_schema.

-- Name the proxy's address instead of '%' where you can.
CREATE USER 'hushproxy'@'%' IDENTIFIED BY 'CHANGE_ME' REQUIRE SSL;

-- DML only is enough when migrations run through another path; the DDL privileges are needed
-- when the application creates or alters its tables through the proxy.
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES
  ON `CHANGE_ME_app_schema`.* TO 'hushproxy'@'%';

-- Optional, also accepted by the start-up check:
--   CREATE TEMPORARY TABLES, LOCK TABLES, CREATE VIEW, SHOW VIEW

-- "hushsql rotate" uses this account too: it needs SELECT and UPDATE on the protected tables.

-- Check: exactly one USAGE line and the schema-level lines above.
SHOW GRANTS FOR 'hushproxy'@'%';
