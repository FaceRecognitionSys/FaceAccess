#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z_][a-z0-9_]{0,62}$')]
    [string]$Database,

    [string]$Psql = 'psql'
)

$ErrorActionPreference = 'Stop'
if ($Database -in @('postgres', 'template0', 'template1')) {
    throw 'Select a dedicated FaceAccess database.'
}

$migrationDirectory = Join-Path $PSScriptRoot 'migrations'
$manifest = Get-Content -LiteralPath (Join-Path $migrationDirectory 'manifest.json') -Raw |
    ConvertFrom-Json -NoEnumerate
if ($manifest -isnot [array] -or $manifest.Count -eq 0) {
    throw 'Expected a nonempty migration manifest array.'
}

$utf8 = [Text.UTF8Encoding]::new($false, $true)
$migrations = for ($index = 0; $index -lt $manifest.Count; $index++) {
    $name = $manifest[$index]
    $version = $index + 1
    $prefix = '{0:D4}' -f $version
    if ($name -isnot [string] -or $name -cnotmatch ('^{0}_[a-z0-9_]+\.sql$' -f $prefix)) {
        throw "Expected an ordered migration filename for version $version."
    }
    $source = [IO.File]::ReadAllText((Join-Path $migrationDirectory $name), $utf8)
    $source = $source.Replace("`r`n", "`n").Replace("`r", "`n")
    if ($source -notmatch '(?m)^\s*(?!\s|--|/\*)\S') {
        throw "Migration $name contains no executable SQL."
    }
    $bytes = $utf8.GetBytes($source)
    @{
        version = $version
        name = $name
        checksum = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        body = [Convert]::ToBase64String($bytes)
    }
}
$json = ConvertTo-Json -InputObject @($migrations) -Compress

# All SQL is sent to one psql session. The payload uses validated filenames and
# encoded SQL bodies, so file contents cannot become psql commands or end the batch.
$sql = @'
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
DO $guard$
BEGIN
    IF current_database() <> '__TARGET__'
       OR current_setting('server_version_num')::integer < 170000
       OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname = session_user AND rolsuper)
       OR NOT pg_has_role(session_user, 'faceaccess_migration', 'SET') THEN
        RAISE EXCEPTION 'Use the migration login on the dedicated PostgreSQL 17+ target';
    END IF;
END;
$guard$;
SELECT pg_advisory_xact_lock(1748275190, 1);
SET LOCAL ROLE faceaccess_owner;

CREATE TABLE IF NOT EXISTS faceaccess.schema_migrations (
    version integer PRIMARY KEY CHECK (version > 0),
    name text NOT NULL UNIQUE,
    checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE faceaccess.schema_migrations FROM PUBLIC;

DO $runner$
DECLARE
    manifest constant jsonb := '__MANIFEST__'::jsonb;
    migration record;
    applied_count integer;
BEGIN
    SELECT count(*) INTO applied_count FROM faceaccess.schema_migrations;
    IF EXISTS (
        SELECT 1 FROM faceaccess.schema_migrations h
        LEFT JOIN jsonb_to_recordset(manifest) AS m(version integer, name text, checksum text)
            USING (version)
        WHERE h.version > applied_count
           OR h.name IS DISTINCT FROM m.name
           OR h.checksum IS DISTINCT FROM m.checksum
    ) THEN
        RAISE EXCEPTION 'Migration history does not match the manifest prefix (version, name or checksum)';
    END IF;

    FOR migration IN
        SELECT * FROM jsonb_to_recordset(manifest)
            AS m(version integer, name text, checksum text, body text)
        WHERE version > applied_count ORDER BY version
    LOOP
        RAISE NOTICE 'Applying %', migration.name;
        EXECUTE convert_from(decode(migration.body, 'base64'), 'UTF8');
        INSERT INTO faceaccess.schema_migrations(version, name, checksum)
        VALUES (migration.version, migration.name, migration.checksum);
    END LOOP;
    IF applied_count = jsonb_array_length(manifest) THEN
        RAISE NOTICE 'No pending migrations';
    END IF;
END;
$runner$;
COMMIT;
'@
$sql = $sql.Replace('__TARGET__', $Database).Replace('__MANIFEST__', $json)
$sql | & $Psql -X -w -v ON_ERROR_STOP=1 -d $Database -f -
if ($LASTEXITCODE -ne 0) {
    throw "Migration runner failed (psql exit $LASTEXITCODE)."
}
