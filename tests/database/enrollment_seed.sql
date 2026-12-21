\set ON_ERROR_STOP on
DO $test$
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR session_user <> 'fa_rls_provisioning'
       OR current_user <> session_user THEN
        RAISE EXCEPTION 'Expected the actual provisioning test login';
    END IF;
END;
$test$;
SELECT * FROM faceaccess_api.provision_organization('Rollback test','enroll-rollback','Synthetic','Test','Admin','admin','00000000-0000-0000-0000-000000000812');
SELECT * FROM faceaccess_api.provision_organization('Race test','enroll-race','Synthetic','Test','Admin','admin','00000000-0000-0000-0000-000000000813');
SELECT * FROM faceaccess_api.provision_organization('Expiry test','enroll-expired','Synthetic','Test','Admin','admin','00000000-0000-0000-0000-000000000814');
SELECT * FROM faceaccess_api.provision_organization('Unapproved test','enroll-unapproved','Synthetic','Test','Admin','admin','00000000-0000-0000-0000-000000000815');
SELECT * FROM faceaccess_api.provision_organization('Existing credential test','enroll-existing','Synthetic','Test','Admin','admin','00000000-0000-0000-0000-000000000816');
