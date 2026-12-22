-- Run only on the authorized disposable/development target before 0009.
\ir _check_target.sql

BEGIN;
SET LOCAL search_path = pg_catalog;

CREATE SCHEMA faceaccess_auth_internal AUTHORIZATION faceaccess_owner;
REVOKE ALL ON SCHEMA faceaccess_auth_internal FROM PUBLIC;

CREATE ROLE faceaccess_activation_approval
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_admin_password_verifier
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_admin_mfa_verifier
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_activation_approval_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_activation_password_lookup_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_activation_password_result_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_activation_totp_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_activation_finalize_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_activation_eligibility_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

GRANT faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner,
    faceaccess_activation_eligibility_owner TO faceaccess_owner
    WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE :"faceaccess_database" TO faceaccess_activation_approval, faceaccess_admin_password_verifier, faceaccess_admin_mfa_verifier;
COMMIT;
