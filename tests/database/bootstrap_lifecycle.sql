-- Loaded only by the disposable 0035 profile. Never part of the default bootstrap.
BEGIN;
DO $$
DECLARE r text;
BEGIN
    IF current_database()<>'faceaccess_role_test' OR inet_server_addr()<>'127.0.0.1'::inet OR inet_server_port()=5432 THEN
        RAISE EXCEPTION 'Disposable lifecycle target required';
    END IF;
    FOREACH r IN ARRAY ARRAY['transition','gateway','supervisor','reader'] LOOP
        EXECUTE format('CREATE ROLE fa121_%I NOLOGIN NOINHERIT NOBYPASSRLS',r);
        EXECUTE format('GRANT CONNECT ON DATABASE faceaccess_role_test TO fa121_%I',r);
        EXECUTE format('CREATE ROLE fa121_%I NOLOGIN NOINHERIT NOBYPASSRLS',r||'_owner');
        EXECUTE format('GRANT fa121_%I TO faceaccess_owner WITH INHERIT FALSE, SET TRUE, ADMIN FALSE',r||'_owner');
    END LOOP;
END $$;
CREATE SCHEMA lifecycle AUTHORIZATION faceaccess_owner;
COMMIT;
