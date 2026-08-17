CREATE TABLE IF NOT EXISTS users (
  id uuid PRIMARY KEY,
  username text NOT NULL UNIQUE,
  password_hash text NOT NULL,
  role text NOT NULL CHECK (role IN ('owner','user')),
  must_change_password boolean NOT NULL DEFAULT true,
  suspended boolean NOT NULL DEFAULT false,
  domain_quota integer NOT NULL DEFAULT 3,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash bytea PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS suffixes (
  name text PRIMARY KEY,
  owner_only boolean NOT NULL DEFAULT false,
  enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE IF NOT EXISTS domains (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id),
  hostname text NOT NULL UNIQUE,
  suspended boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz
);
CREATE TABLE IF NOT EXISTS records (
  id uuid PRIMARY KEY,
  domain_id uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  name text NOT NULL DEFAULT '@',
  type text NOT NULL CHECK (type IN ('A','AAAA','CNAME','TXT','SRV','TUNNEL')),
  value text NOT NULL,
  port integer,
  priority integer,
  ttl integer NOT NULL DEFAULT 60 CHECK (ttl BETWEEN 30 AND 86400),
  UNIQUE(domain_id,name,type,value)
);
CREATE TABLE IF NOT EXISTS tunnels (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name text NOT NULL,
  client_token_hash bytea,
  revoked boolean NOT NULL DEFAULT false,
  last_seen_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(user_id,name)
);
CREATE TABLE IF NOT EXISTS enrollment_tokens (
  token_hash bytea PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tunnel_name text NOT NULL,
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE TABLE IF NOT EXISTS audit_log (
  id bigserial PRIMARY KEY,
  actor_id uuid REFERENCES users(id),
  action text NOT NULL,
  target text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS domains_user_idx ON domains(user_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS records_domain_idx ON records(domain_id);
CREATE INDEX IF NOT EXISTS audit_created_idx ON audit_log(created_at DESC);
