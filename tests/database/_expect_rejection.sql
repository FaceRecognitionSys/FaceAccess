-- Within a disposable fixture transaction, require the specific failure.
CREATE FUNCTION pg_temp.expect_rejection(statement text, expected_state text, expected_constraint text)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    actual_constraint text;
BEGIN
    EXECUTE statement;
    RAISE EXCEPTION 'Expected rejection by %', expected_constraint;
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS actual_constraint = CONSTRAINT_NAME;
    IF SQLSTATE <> expected_state OR actual_constraint IS DISTINCT FROM expected_constraint THEN
        RAISE;
    END IF;
END;
$test$;
