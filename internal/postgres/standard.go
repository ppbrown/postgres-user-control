package postgres

// StandardRoles are the built-in group roles that Create standard roles
// makes, ordered from highest to lowest power.
var StandardRoles = []string{"admin", "readwrite", "readonly"}

// StandardRoleStatements creates each standard role, NOLOGIN, only if no role
// of that name exists; existing roles are left untouched. Everything granted
// is cluster-wide, so it covers every current and future database. It needs
// PostgreSQL 14 or later for pg_read_all_data and pg_write_all_data, and a
// superuser connection user to create admin.
//
// admin is SUPERUSER. Role attributes are not inherited, so members become
// superuser only after SET ROLE admin; admin's pg_* memberships, which are
// inherited, give members full read, write, monitoring, and maintenance
// without switching.
func StandardRoleStatements() []string {
	return []string{
		`DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'readonly') THEN
    CREATE ROLE readonly NOLOGIN;
    GRANT pg_read_all_data TO readonly;
  END IF;
END
$$;`,
		`DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'readwrite') THEN
    CREATE ROLE readwrite NOLOGIN;
    GRANT pg_read_all_data, pg_write_all_data TO readwrite;
  END IF;
END
$$;`,
		`DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'admin') THEN
    CREATE ROLE admin NOLOGIN SUPERUSER;
    GRANT pg_read_all_data, pg_write_all_data, pg_monitor, pg_signal_backend TO admin;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'pg_maintain') THEN
      GRANT pg_maintain TO admin;
    END IF;
  END IF;
END
$$;`,
	}
}
