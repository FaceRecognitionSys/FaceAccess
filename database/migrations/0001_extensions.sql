-- Extension installation belongs to the privileged provisioning script.
DO $extensions$
DECLARE
    extension_name text;
    expected_version text;
    installed_version text;
    installed_schema text;
BEGIN
    FOR extension_name, expected_version IN
        SELECT * FROM (VALUES ('vector', '1.0.0'), ('btree_gist', '1.7')) AS required(name, version)
    LOOP
        SELECT e.extversion, n.nspname INTO installed_version, installed_schema
        FROM pg_catalog.pg_extension e
        JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
        WHERE e.extname = extension_name;

        IF installed_version IS DISTINCT FROM expected_version
           OR installed_schema IS DISTINCT FROM 'public' THEN
            RAISE EXCEPTION 'Expected extension % version % in public, found % in %',
                extension_name, expected_version, installed_version, installed_schema
                USING HINT = 'Have a bootstrap administrator review database/bootstrap/03_provision_extensions.sql.';
        END IF;
    END LOOP;
END;
$extensions$;
