\set ON_ERROR_STOP on

BEGIN;

CREATE FUNCTION pg_temp.expect_error(statement text, expected_state text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE statement;
    RAISE EXCEPTION 'expected % but statement succeeded: %', expected_state, statement;
EXCEPTION
    WHEN OTHERS THEN
        IF SQLSTATE <> expected_state THEN
            RAISE EXCEPTION 'expected % but got % (%): %', expected_state, SQLSTATE, SQLERRM, statement;
        END IF;
END;
$$;

CREATE FUNCTION pg_temp.expect_count(query text, expected bigint) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    actual bigint;
BEGIN
    EXECUTE query INTO actual;
    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'expected % rows but got %: %', expected, actual, query;
    END IF;
END;
$$;

CREATE ROLE test_loader LOGIN IN ROLE aisoc_loader;
CREATE ROLE test_reader LOGIN IN ROLE aisoc_reader;
CREATE ROLE test_outsider LOGIN;
GRANT EXECUTE ON FUNCTION pg_temp.expect_error(text, text), pg_temp.expect_count(text, bigint) TO test_loader, test_reader, test_outsider;

INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, username, first_seen, last_seen, event_count)
VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.10', 'root', '2026-03-01 10:00:00+00', '2026-03-01 10:00:40+00', 6);
INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count, distinct_users)
VALUES ('password_spraying', 'medium', 'T1110.003', '2001:db8::7', '2026-03-01 11:00:00+00', '2026-03-01 11:05:00+00', 8, 8);
INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, username, first_seen, last_seen, event_count)
VALUES ('success_after_failures', 'critical', 'T1078', '198.51.100.4', 'admin', '2026-03-01 12:00:00+00', '2026-03-01 12:01:00+00', 6);

SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'urgent', 'T1110.001', '203.0.113.1', now(), now(), 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('Brute-Force', 'high', 'T1110.001', '203.0.113.1', now(), now(), 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.1', '203.0.113.1', now(), now(), 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.0/24', now(), now(), 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '2001:db8::/64', now(), now(), 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', '2026-03-02+00', '2026-03-01+00', 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', now(), now(), 0)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count, distinct_users) VALUES ('password_spraying', 'medium', 'T1110.003', '203.0.113.1', now(), now(), 5, 6)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, username, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', '', now(), now(), 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, username, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', repeat('a', 65), now(), now(), 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, username, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', 'two words', now(), now(), 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', '-infinity', now(), 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', now(), 'infinity', 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', now(), now() + interval '2 days', 5)$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', 'not-an-ip', now(), now(), 5)$$, '22P02');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (id, rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES (999, 'brute_force', 'high', 'T1110.001', '203.0.113.1', now(), now(), 5)$$, '428C9');

SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count, distinct_users) VALUES ('password_spraying', 'medium', 'T1110.003', '2001:db8::7', '2026-03-01 11:00:00+00', '2026-03-01 11:09:00+00', 9, 9)$$, '23505');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, username, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.10', 'root', '2026-03-01 10:00:00+00', '2026-03-01 10:00:59+00', 9)$$, '23505');
INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, username, first_seen, last_seen, event_count)
VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.10', 'Root', '2026-03-01 10:00:00+00', '2026-03-01 10:00:40+00', 5);

INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence)
SELECT id, 'llm', 'gemini', true, true, 'Login succeeded after repeated failures.', 'high', ARRAY['Confirm with the account owner', 'Review sessions from this IP'], 'medium'
FROM aisoc.alerts WHERE rule_id = 'success_after_failures';
INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence)
SELECT id, 'fallback', 'template', false, false, 'Template summary.', 'critical', ARRAY['Review the evidence'], 'low'
FROM aisoc.alerts WHERE rule_id = 'success_after_failures';
INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence)
SELECT id, 'llm', 'fake', false, false, 'Fake backend summary.', 'high', ARRAY['Review the evidence'], 'low'
FROM aisoc.alerts WHERE rule_id = 'brute_force' AND username = 'root';

SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), 'llm', 'fake', true, false, 's', 'high', ARRAY['a'], 'low' FROM aisoc.alerts$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), 'fallback', 'gemini', false, false, 's', 'high', ARRAY['a'], 'low' FROM aisoc.alerts$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), 'llm', 'template', false, false, 's', 'high', ARRAY['a'], 'low' FROM aisoc.alerts$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), 'llm', 'gemini', false, false, 's', 'high', ARRAY['a'], 'low' FROM aisoc.alerts$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), 'fallback', 'template', false, false, repeat('x', 501), 'high', ARRAY['a'], 'low' FROM aisoc.alerts$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), 'fallback', 'template', false, false, 's', 'high', ARRAY['a','b','c','d','e','f'], 'low' FROM aisoc.alerts$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), 'fallback', 'template', false, false, 's', 'high', ARRAY[]::text[], 'low' FROM aisoc.alerts$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), 'fallback', 'template', false, false, 's', 'high', ARRAY['a', NULL], 'low' FROM aisoc.alerts$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), 'fallback', 'template', false, false, 's', 'high', ARRAY[['a'],['b']], 'low' FROM aisoc.alerts$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) VALUES (424242, 'fallback', 'template', false, false, 's', 'high', ARRAY['a'], 'low')$$, '23503');

SET ROLE test_loader;
INSERT INTO aisoc.alerts AS a (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count, distinct_users)
VALUES ('password_spraying', 'medium', 'T1110.003', '2001:db8::7', '2026-03-01 11:00:00+00', '2026-03-01 11:09:00+00', 12, 11)
ON CONFLICT ON CONSTRAINT alerts_identity DO UPDATE
SET last_seen = GREATEST(a.last_seen, EXCLUDED.last_seen),
    event_count = GREATEST(a.event_count, EXCLUDED.event_count),
    distinct_users = EXCLUDED.distinct_users;
SELECT pg_temp.expect_count($$SELECT count(*) FROM aisoc.alerts WHERE rule_id = 'password_spraying' AND event_count = 12 AND distinct_users = 11$$, 1);
INSERT INTO aisoc.analyses (alert_id, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence)
SELECT id, 'over_budget', 'template', false, false, 'Not sent to the model.', 'medium', ARRAY['Review the evidence'], 'low'
FROM aisoc.alerts WHERE rule_id = 'password_spraying';
SELECT pg_temp.expect_error($$UPDATE aisoc.alerts SET rule_id = 'brute_force'$$, '42501');
SELECT pg_temp.expect_error($$UPDATE aisoc.alerts SET severity = 'low'$$, '42501');
SELECT pg_temp.expect_error($$UPDATE aisoc.alerts SET mitre_technique = 'T1078'$$, '42501');
SELECT pg_temp.expect_error($$UPDATE aisoc.alerts SET updated_at = '2000-01-01+00'$$, '42501');
SELECT pg_temp.expect_error($$UPDATE aisoc.alerts SET event_count = event_count - 1 WHERE rule_id = 'password_spraying'$$, '23514');
SELECT pg_temp.expect_error($$UPDATE aisoc.alerts SET last_seen = last_seen - interval '1 second' WHERE rule_id = 'password_spraying'$$, '23514');
SELECT pg_temp.expect_error($$UPDATE aisoc.alerts SET distinct_users = distinct_users - 1 WHERE rule_id = 'password_spraying'$$, '23514');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count, loaded_at) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', now(), now(), 5, '2000-01-01+00')$$, '42501');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count, updated_at) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', now(), now(), 5, '2000-01-01+00')$$, '42501');
SELECT pg_temp.expect_error($$INSERT INTO aisoc.analyses (alert_id, analyzed_at, source, backend, ai_generated, severity_downgraded, summary, severity_assessment, recommended_actions, confidence) SELECT min(id), '2000-01-01+00', 'fallback', 'template', false, false, 's', 'high', ARRAY['a'], 'low' FROM aisoc.alerts$$, '42501');
SELECT pg_temp.expect_error($$UPDATE aisoc.alerts SET source_ip = '192.0.2.1'$$, '42501');
SELECT pg_temp.expect_error($$UPDATE aisoc.analyses SET summary = 'rewritten'$$, '42501');
SELECT pg_temp.expect_error($$DELETE FROM aisoc.alerts$$, '42501');
SELECT pg_temp.expect_error($$DELETE FROM aisoc.analyses$$, '42501');
SELECT pg_temp.expect_error($$TRUNCATE aisoc.alerts$$, '42501');
SELECT pg_temp.expect_error($$CREATE TABLE aisoc.planted (x int)$$, '42501');
SELECT pg_temp.expect_error($$CREATE TABLE public.planted (x int)$$, '42501');
SELECT pg_temp.expect_error($$ALTER TABLE aisoc.alerts DROP CONSTRAINT alerts_identity$$, '42501');
RESET ROLE;

UPDATE aisoc.alerts SET updated_at = '2000-01-01+00' WHERE rule_id = 'password_spraying';
SELECT pg_temp.expect_count($$SELECT count(*) FROM aisoc.alerts WHERE updated_at = '2000-01-01+00'$$, 0);
SELECT pg_temp.expect_count($$SELECT count(*) FROM (VALUES
    (has_database_privilege('test_outsider', current_database(), 'CONNECT')),
    (has_database_privilege('test_outsider', current_database(), 'TEMPORARY')),
    (has_database_privilege('test_reader', current_database(), 'TEMPORARY')),
    (has_database_privilege('test_loader', current_database(), 'TEMPORARY')),
    (has_function_privilege('test_loader', 'aisoc.alerts_grow_only()', 'EXECUTE')),
    (has_function_privilege('test_outsider', 'aisoc.alerts_grow_only()', 'EXECUTE'))
) AS p(granted) WHERE granted$$, 0);
SELECT pg_temp.expect_count($$SELECT count(*) FROM (VALUES
    (has_database_privilege('test_reader', current_database(), 'CONNECT')),
    (has_database_privilege('test_loader', current_database(), 'CONNECT'))
) AS p(granted) WHERE granted$$, 2);

SET ROLE test_reader;
SELECT pg_temp.expect_error($$SELECT count(*) FROM aisoc.alerts$$, '42501');
SELECT pg_temp.expect_error($$SELECT count(*) FROM aisoc.analyses$$, '42501');
SELECT pg_temp.expect_count($$SELECT count(*) FROM aisoc.alert_triage$$, 4);
SELECT pg_temp.expect_count($$SELECT count(*) FROM aisoc.analysis_history$$, 4);
SELECT pg_temp.expect_count($$SELECT count(*) FROM (VALUES
    (aisoc.display('root', true) = 'root'),
    (aisoc.display(U&'\0430dmin', true) = '[U+0430]dmin'),
    (aisoc.display(U&'adm\202Eni', true) = 'adm[U+202E]ni'),
    (aisoc.display('=HYPERLINK("x")', true) = '''=HYPERLINK("x")'),
    (aisoc.display('-cmd', true) = '''-cmd'),
    (aisoc.display('@SUM(1)', false) = '''@SUM(1)'),
    (aisoc.display(U&'Caf\00E9 ok', false) = U&'Caf\00E9 ok'),
    (aisoc.display(U&'a\200Bb\202Ec\0007d', false) = 'a[U+200B]b[U+202E]c[U+0007]d'),
    (aisoc.display('', false) = ''),
    (aisoc.display(NULL, true) IS NULL),
    (aisoc.display(U&'\+01D41Admin', true) = '[U+1D41A]dmin'),
    (aisoc.display(U&'\+0E0041', true) = '[U+E0041]'),
    (aisoc.display('[U+0430]dmin', true) = '[U+005B]U+0430]dmin'),
    (aisoc.display('''=x', true) = '[U+0027]=x'),
    (aisoc.display('[note]', false) = '[note]')
) AS p(ok) WHERE ok$$, 15);
SELECT pg_temp.expect_count($$SELECT count(*) FROM aisoc.alert_triage WHERE username = '[U+0430]dmin'$$, 0);
SELECT pg_temp.expect_count($$SELECT analysis_count FROM aisoc.alert_triage WHERE rule_id = 'success_after_failures' AND analysis_source = 'fallback' AND backend = 'template'$$, 2);
SELECT pg_temp.expect_count($$SELECT count(*) FROM aisoc.alert_triage WHERE username = 'Root' AND analysis_source IS NULL AND analysis_count = 0$$, 1);
SELECT pg_temp.expect_count($$SELECT count(*) FROM aisoc.analysis_history WHERE recommended_actions = '1. Confirm with the account owner | 2. Review sessions from this IP'$$, 1);
SELECT pg_temp.expect_count($$SELECT count(*) FROM (VALUES
    (has_table_privilege('test_reader', 'aisoc.alert_triage', 'INSERT,UPDATE,DELETE,TRUNCATE')),
    (has_table_privilege('test_reader', 'aisoc.analysis_history', 'INSERT,UPDATE,DELETE,TRUNCATE')),
    (has_table_privilege('test_loader', 'aisoc.alert_triage', 'SELECT')),
    (has_function_privilege('test_loader', 'aisoc.display(text, boolean)', 'EXECUTE')),
    (has_function_privilege('test_outsider', 'aisoc.display(text, boolean)', 'EXECUTE'))
) AS p(granted) WHERE granted$$, 0);
SELECT pg_temp.expect_error($$INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, first_seen, last_seen, event_count) VALUES ('brute_force', 'high', 'T1110.001', '203.0.113.1', now(), now(), 5)$$, '42501');
SELECT pg_temp.expect_error($$UPDATE aisoc.alerts SET event_count = 99$$, '42501');
SELECT pg_temp.expect_error($$DELETE FROM aisoc.analyses$$, '42501');
SELECT pg_temp.expect_error($$CREATE TABLE aisoc.planted (x int)$$, '42501');
RESET ROLE;

SET ROLE test_outsider;
SELECT pg_temp.expect_error($$SELECT count(*) FROM aisoc.alerts$$, '42501');
SELECT pg_temp.expect_error($$SELECT count(*) FROM aisoc.analyses$$, '42501');
RESET ROLE;

DELETE FROM aisoc.alerts WHERE rule_id = 'success_after_failures';
SELECT pg_temp.expect_count($$SELECT count(*) FROM aisoc.analyses$$, 2);

ROLLBACK;

\echo 'schema tests passed'
