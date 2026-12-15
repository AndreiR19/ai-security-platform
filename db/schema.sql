BEGIN;

CREATE SCHEMA aisoc;

CREATE TABLE aisoc.alerts (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_id         text        NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9_]{0,63}$'),
    severity        text        NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    mitre_technique text        NOT NULL CHECK (mitre_technique ~ '^T[0-9]{4}(\.[0-9]{3})?$'),
    source_ip       inet        NOT NULL CHECK (masklen(source_ip) = CASE family(source_ip) WHEN 4 THEN 32 ELSE 128 END),
    username        text        CHECK (char_length(username) BETWEEN 1 AND 64 AND username !~ '\s'),
    first_seen      timestamptz NOT NULL CHECK (isfinite(first_seen)),
    last_seen       timestamptz NOT NULL CHECK (isfinite(last_seen)),
    event_count     integer     NOT NULL CHECK (event_count >= 1),
    distinct_users  integer     CHECK (distinct_users BETWEEN 1 AND event_count),
    loaded_at       timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CHECK (first_seen <= last_seen),
    CHECK (last_seen <= updated_at + interval '1 day'),
    CONSTRAINT alerts_identity UNIQUE NULLS NOT DISTINCT (rule_id, source_ip, username, first_seen)
);

CREATE INDEX alerts_last_seen_idx ON aisoc.alerts (last_seen DESC);

CREATE FUNCTION aisoc.alerts_grow_only() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF NEW.event_count < OLD.event_count
       OR NEW.last_seen < OLD.last_seen
       OR NEW.distinct_users < OLD.distinct_users THEN
        RAISE EXCEPTION 'alert counters may only grow' USING ERRCODE = '23514';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER alerts_grow_only
    BEFORE UPDATE ON aisoc.alerts
    FOR EACH ROW EXECUTE FUNCTION aisoc.alerts_grow_only();

CREATE TABLE aisoc.analyses (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id            bigint      NOT NULL REFERENCES aisoc.alerts (id) ON DELETE CASCADE,
    analyzed_at         timestamptz NOT NULL DEFAULT now(),
    source              text        NOT NULL CHECK (source IN ('llm', 'fallback', 'over_budget', 'rate_limited', 'backend_unavailable')),
    backend             text        NOT NULL CHECK (backend IN ('gemini', 'fake', 'template')),
    ai_generated        boolean     NOT NULL,
    severity_downgraded boolean     NOT NULL,
    summary             text        NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 500),
    severity_assessment text        NOT NULL CHECK (severity_assessment IN ('low', 'medium', 'high', 'critical')),
    recommended_actions text[]      NOT NULL CHECK (
        cardinality(recommended_actions) BETWEEN 1 AND 5
        AND array_ndims(recommended_actions) = 1
        AND array_position(recommended_actions, NULL) IS NULL
    ),
    confidence          text        NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    CHECK ((source = 'llm') = (backend <> 'template')),
    CHECK (ai_generated = (source = 'llm' AND backend = 'gemini'))
);

CREATE INDEX analyses_alert_latest_idx ON aisoc.analyses (alert_id, analyzed_at DESC);

CREATE ROLE aisoc_loader NOLOGIN;
CREATE ROLE aisoc_reader NOLOGIN;

DO $$
BEGIN
    EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO aisoc_loader, aisoc_reader', current_database());
END;
$$;

REVOKE ALL ON SCHEMA aisoc FROM PUBLIC;
GRANT USAGE ON SCHEMA aisoc TO aisoc_loader, aisoc_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA aisoc REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
REVOKE ALL ON FUNCTION aisoc.alerts_grow_only() FROM PUBLIC;

GRANT SELECT ON aisoc.alerts TO aisoc_loader;
GRANT INSERT (rule_id, severity, mitre_technique, source_ip, username, first_seen, last_seen, event_count, distinct_users)
    ON aisoc.alerts TO aisoc_loader;
GRANT UPDATE (last_seen, event_count, distinct_users) ON aisoc.alerts TO aisoc_loader;
GRANT SELECT ON aisoc.analyses TO aisoc_loader;
GRANT INSERT (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence)
    ON aisoc.analyses TO aisoc_loader;

CREATE FUNCTION aisoc.display(value text, ascii_only boolean) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
BEGIN ATOMIC
    SELECT CASE WHEN escaped ~ '^[=+@-]' THEN '''' || escaped ELSE escaped END
    FROM (
        SELECT coalesce(string_agg(
            CASE
                WHEN ascii_only AND (c !~ '^[!-~]$' OR c IN ('[', ''''))
                    THEN '[U+' || upper(lpad(to_hex(ascii(c)), greatest(4, length(to_hex(ascii(c)))), '0')) || ']'
                WHEN NOT ascii_only AND c ~ '^[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\uFFF9-\uFFFB]$'
                    THEN '[U+' || upper(lpad(to_hex(ascii(c)), greatest(4, length(to_hex(ascii(c)))), '0')) || ']'
                ELSE c
            END, '' ORDER BY n), '') AS escaped
        FROM unnest(string_to_array(value, NULL)) WITH ORDINALITY AS chars(c, n)
    ) AS e;
END;

CREATE VIEW aisoc.alert_triage AS
SELECT
    a.id AS alert_id,
    a.severity,
    CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END AS severity_rank,
    a.rule_id,
    a.mitre_technique,
    host(a.source_ip) AS source_ip,
    aisoc.display(a.username, true) AS username,
    a.first_seen,
    a.last_seen,
    a.event_count,
    a.distinct_users,
    a.updated_at,
    latest.analyzed_at,
    latest.source AS analysis_source,
    latest.backend,
    latest.ai_generated,
    latest.severity_downgraded,
    latest.severity_assessment,
    latest.confidence,
    aisoc.display(latest.summary, false) AS summary,
    (SELECT count(*) FROM aisoc.analyses AS c WHERE c.alert_id = a.id) AS analysis_count
FROM aisoc.alerts AS a
LEFT JOIN LATERAL (
    SELECT n.analyzed_at, n.source, n.backend, n.ai_generated, n.severity_downgraded,
           n.severity_assessment, n.confidence, n.summary
    FROM aisoc.analyses AS n
    WHERE n.alert_id = a.id
    ORDER BY n.analyzed_at DESC, n.id DESC
    LIMIT 1
) AS latest ON true;

CREATE VIEW aisoc.analysis_history AS
SELECT
    n.id AS analysis_id,
    n.alert_id,
    n.analyzed_at,
    n.source,
    n.backend,
    n.ai_generated,
    n.severity_downgraded,
    n.severity_assessment,
    n.confidence,
    aisoc.display(n.summary, false) AS summary,
    (
        SELECT string_agg(o || '. ' || aisoc.display(action, false), ' | ' ORDER BY o)
        FROM unnest(n.recommended_actions) WITH ORDINALITY AS r(action, o)
    ) AS recommended_actions
FROM aisoc.analyses AS n;

REVOKE ALL ON FUNCTION aisoc.display(text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION aisoc.display(text, boolean) TO aisoc_reader;
GRANT SELECT ON aisoc.alert_triage, aisoc.analysis_history TO aisoc_reader;

COMMIT;
