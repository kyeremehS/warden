-- Tenant isolation via row-level security.
-- Runtime connections must set warden.customer_id = '<uuid>'.
-- Superuser/admin connections bypass RLS by design.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'warden_tenant') THEN
    CREATE ROLE warden_tenant LOGIN PASSWORD 'warden_tenant';
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO warden_tenant;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO warden_tenant;
REVOKE UPDATE, DELETE ON TABLE audit_entries FROM warden_tenant;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO warden_tenant;
ALTER DEFAULT PRIVILEGES FOR ROLE warden IN SCHEMA public
  GRANT SELECT, INSERT ON TABLES TO warden_tenant;
ALTER DEFAULT PRIVILEGES FOR ROLE warden IN SCHEMA public
  GRANT USAGE ON SEQUENCES TO warden_tenant;

DO $$
DECLARE
  t text;
  setting_sql text := $setting$customer_id = current_setting('warden.customer_id', true)::uuid$setting$;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'assets', 'scopes', 'events', 'incidents',
    'actions', 'findings'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    IF NOT EXISTS (
      SELECT 1 FROM pg_policies
      WHERE schemaname = 'public' AND tablename = t AND policyname = 'tenant_isolation'
    ) THEN
      EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (%s) WITH CHECK (%s)', t, setting_sql, setting_sql);
    END IF;
  END LOOP;
END $$;

DO $$
DECLARE
  setting_sql text := $setting$customer_id = current_setting('warden.customer_id', true)::uuid$setting$;
BEGIN
  ALTER TABLE audit_entries ENABLE ROW LEVEL SECURITY;
  ALTER TABLE audit_entries FORCE ROW LEVEL SECURITY;
  DROP POLICY IF EXISTS tenant_isolation ON audit_entries;
  DROP POLICY IF EXISTS tenant_isolation_insert ON audit_entries;
  EXECUTE format(
    'CREATE POLICY tenant_isolation ON audit_entries FOR SELECT USING (%s)',
    setting_sql
  );
  EXECUTE format(
    'CREATE POLICY tenant_isolation_insert ON audit_entries FOR INSERT WITH CHECK (%s)',
    setting_sql
  );
END $$;

DO $$
BEGIN
  ALTER TABLE customers ENABLE ROW LEVEL SECURITY;
  ALTER TABLE customers FORCE ROW LEVEL SECURITY;
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'customers' AND policyname = 'tenant_isolation'
  ) THEN
    CREATE POLICY tenant_isolation ON customers
      USING (id = current_setting('warden.customer_id', true)::uuid)
      WITH CHECK (id = current_setting('warden.customer_id', true)::uuid);
  END IF;
END $$;

DO $$
BEGIN
  ALTER TABLE scope_assets ENABLE ROW LEVEL SECURITY;
  ALTER TABLE scope_assets FORCE ROW LEVEL SECURITY;
  DROP POLICY IF EXISTS tenant_isolation ON scope_assets;
  CREATE POLICY tenant_isolation ON scope_assets
    USING (
      EXISTS (
        SELECT 1 FROM scopes s
        WHERE s.id = scope_assets.scope_id
          AND s.customer_id = current_setting('warden.customer_id', true)::uuid
      )
      AND EXISTS (
        SELECT 1 FROM assets a
        WHERE a.id = scope_assets.asset_id
          AND a.customer_id = current_setting('warden.customer_id', true)::uuid
      )
    )
    WITH CHECK (
      EXISTS (
        SELECT 1 FROM scopes s
        WHERE s.id = scope_assets.scope_id
          AND s.customer_id = current_setting('warden.customer_id', true)::uuid
      )
      AND EXISTS (
        SELECT 1 FROM assets a
        WHERE a.id = scope_assets.asset_id
          AND a.customer_id = current_setting('warden.customer_id', true)::uuid
      )
    );
END $$;

DO $$
BEGIN
  ALTER TABLE incident_events ENABLE ROW LEVEL SECURITY;
  ALTER TABLE incident_events FORCE ROW LEVEL SECURITY;
  DROP POLICY IF EXISTS tenant_isolation ON incident_events;
  CREATE POLICY tenant_isolation ON incident_events
    USING (
      EXISTS (
        SELECT 1 FROM incidents i
        WHERE i.id = incident_events.incident_id
          AND i.customer_id = current_setting('warden.customer_id', true)::uuid
      )
      AND EXISTS (
        SELECT 1 FROM events e
        WHERE e.id = incident_events.event_id
          AND e.customer_id = current_setting('warden.customer_id', true)::uuid
      )
    )
    WITH CHECK (
      EXISTS (
        SELECT 1 FROM incidents i
        WHERE i.id = incident_events.incident_id
          AND i.customer_id = current_setting('warden.customer_id', true)::uuid
      )
      AND EXISTS (
        SELECT 1 FROM events e
        WHERE e.id = incident_events.event_id
          AND e.customer_id = current_setting('warden.customer_id', true)::uuid
      )
    );
END $$;

DO $$
BEGIN
  ALTER TABLE incident_timeline ENABLE ROW LEVEL SECURITY;
  ALTER TABLE incident_timeline FORCE ROW LEVEL SECURITY;
  DROP POLICY IF EXISTS tenant_isolation ON incident_timeline;
  CREATE POLICY tenant_isolation ON incident_timeline
    USING (
      EXISTS (
        SELECT 1 FROM incidents i
        WHERE i.id = incident_timeline.incident_id
          AND i.customer_id = current_setting('warden.customer_id', true)::uuid
      )
    )
    WITH CHECK (
      EXISTS (
        SELECT 1 FROM incidents i
        WHERE i.id = incident_timeline.incident_id
          AND i.customer_id = current_setting('warden.customer_id', true)::uuid
      )
    );
END $$;
