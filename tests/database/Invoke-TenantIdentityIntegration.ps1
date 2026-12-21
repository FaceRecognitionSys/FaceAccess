#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PostgresBin,
    [ValidateSet(2, 3, 4, 5, 6, 7, 8)][int]$ThroughMigration = 2
)

$ErrorActionPreference = 'Stop'
$PostgresBin = (Resolve-Path -LiteralPath $PostgresBin).Path
$database = 'faceaccess_role_test'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$cluster = Join-Path $tempRoot ('faceaccess-pg-test-' + [guid]::NewGuid().ToString('N'))
$data = Join-Path $cluster 'data'
$log = Join-Path $cluster 'postgres.log'
$passwordFile = Join-Path $cluster 'init.password'
$passFile = Join-Path $cluster 'pgpass.conf'
$admin = 'fa_test_' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$migrationLogin = 'fa_migration_test'
$psql = Join-Path $PostgresBin 'psql.exe'
$startAttempted = $false
$shutdownVerified = $false

function Invoke-Pg([string]$Name, [string[]]$PgArguments) {
    & (Join-Path $PostgresBin "$Name.exe") @PgArguments
    if ($LASTEXITCODE -ne 0) { throw "$Name exited with code $LASTEXITCODE." }
}

function Start-EnrollmentRaceClient([string]$Fixture, [string]$ApplicationName, [string[]]$Connection, [string]$Ids) {
    $startInfo = [Diagnostics.ProcessStartInfo]::new($psql)
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.Environment['PGAPPNAME'] = $ApplicationName
    foreach ($argument in ($Connection + @('-U', 'fa_rls_authentication', '-v', "enrollment_ids=$Ids", '-f', $Fixture))) {
        $startInfo.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) { throw 'Could not start enrollment race client.' }
    [pscustomobject]@{
        Process = $process
        Output = $process.StandardOutput.ReadToEndAsync()
        Errors = $process.StandardError.ReadToEndAsync()
    }
}

function Wait-EnrollmentActivity([string[]]$Connection, [string]$ApplicationName, [string]$WaitEvent) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $observed = Invoke-Pg psql ($Connection + @('-A', '-t', '-c',
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name = '$ApplicationName' AND wait_event = '$WaitEvent')"))
        if ("$observed" -eq 't') { return }
        Start-Sleep -Milliseconds 100
    } while ($timer.Elapsed.TotalSeconds -lt 8)
    throw "Enrollment race did not observe $ApplicationName waiting on $WaitEvent."
}

function Invoke-EnrollmentRace([string[]]$Connection, [string]$Ids) {
    $clients = @()
    try {
        $clients += Start-EnrollmentRaceClient 'tests/database/enrollment_race_first.sql' 'fa_enroll_first' $Connection $Ids
        Wait-EnrollmentActivity $Connection 'fa_enroll_first' 'PgSleep'
        $clients += Start-EnrollmentRaceClient 'tests/database/enrollment_race_second.sql' 'fa_enroll_second' $Connection $Ids
        Wait-EnrollmentActivity $Connection 'fa_enroll_second' 'advisory'
        foreach ($client in $clients) {
            if (-not $client.Process.WaitForExit(15000)) { throw 'Enrollment race client timed out.' }
            $client.Process.WaitForExit()
            Write-Host $client.Output.GetAwaiter().GetResult()
            if ($client.Process.ExitCode -ne 0) {
                throw "Enrollment race client failed: $($client.Errors.GetAwaiter().GetResult())"
            }
        }
        Write-Host 'Observed the second authentication connection waiting on the tenant transaction lock.'
    }
    finally {
        foreach ($client in $clients) {
            if (-not $client.Process.HasExited) {
                $client.Process.Kill()
                $client.Process.WaitForExit()
            }
            $client.Process.Dispose()
        }
    }
}

$savedEnvironment = @(Get-ChildItem Env: | Where-Object Name -match '^PG')
Push-Location $repository
try {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try { $port = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
    if ($port -le 1024 -or $port -eq 5432) { throw 'Unexpected loopback port.' }

    foreach ($entry in $savedEnvironment) { Remove-Item -LiteralPath ('Env:' + $entry.Name) }
    New-Item -ItemType Directory -Path $cluster | Out-Null
    $adminPassword = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $migrationPassword = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    [IO.File]::WriteAllLines($passwordFile, [string[]]@($adminPassword), [Text.Encoding]::ASCII)
    [IO.File]::WriteAllLines($passFile, [string[]]@(
        ('127.0.0.1:{0}:*:{1}:{2}' -f $port, $admin, $adminPassword),
        ('127.0.0.1:{0}:{1}:{2}:{3}' -f $port, $database, $migrationLogin, $migrationPassword)
    ), [Text.Encoding]::ASCII)
    Remove-Variable adminPassword
    $env:PGPASSFILE = $passFile
    $env:PGCONNECT_TIMEOUT = '5'

    Invoke-Pg initdb @('-D', $data, '--username', $admin, '--auth=scram-sha-256',
        '--pwfile', $passwordFile, '--encoding=UTF8', '--no-locale')
    Remove-Item -LiteralPath $passwordFile
    $startAttempted = $true
    Invoke-Pg pg_ctl @('-D', $data, '-l', $log, '-o', "-h 127.0.0.1 -p $port",
        '-w', '-t', '30', 'start')

    $connection = @('-h', '127.0.0.1', '-p', "$port", '-U', $admin, '-w')
    $identity = Invoke-Pg psql ($connection + @('-X', '-A', '-t', '-d', 'postgres', '-c',
        "SELECT current_setting('data_directory') || '|' || inet_server_port() || '|' || current_setting('server_version')"))
    $identityParts = "$identity".Split('|')
    if ($identityParts.Count -ne 3 -or [IO.Path]::GetFullPath($identityParts[0]) -ne $data -or [int]$identityParts[1] -ne $port) {
        throw 'Connection does not identify the temporary cluster. Refusing database writes.'
    }
    Write-Host "Verified isolated PostgreSQL $($identityParts[2]) on loopback port $port."
    Invoke-Pg createdb ($connection + @('--maintenance-db=postgres', $database))
    $adminConnection = $connection + @('-X', '-v', 'ON_ERROR_STOP=1', '-d', $database)
    foreach ($bootstrap in @('01_create_roles.sql', '02_database_privileges.sql', '03_provision_extensions.sql')) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database", '-f', "database/bootstrap/$bootstrap"))
    }
    if ($ThroughMigration -ge 7) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/04_provisioning_routine_owner.sql'))
    }
    if ($ThroughMigration -ge 8) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/05_initial_admin_enrollment_owners.sql'))
    }

    # Send the generated secret on stdin only, with no query or error echo.
    "CREATE ROLE $migrationLogin LOGIN PASSWORD '$migrationPassword'; GRANT faceaccess_migration TO $migrationLogin WITH INHERIT TRUE, SET TRUE, ADMIN FALSE;" |
        & $psql @adminConnection -q -f - 2>$null
    $provisionExit = $LASTEXITCODE
    Remove-Variable migrationPassword
    if ($provisionExit -ne 0) { throw 'Temporary migration login setup failed.' }
    $env:PGHOST = '127.0.0.1'
    $env:PGPORT = "$port"
    $env:PGUSER = $migrationLogin

    # Keep the suite pinned to the selected prefix as later migrations enter the manifest.
    $manifest = @(Get-Content -Raw database/migrations/manifest.json | ConvertFrom-Json)
    $expectedNames = @('0001_extensions.sql', '0002_tenant_identity_and_sessions.sql',
        '0003_facilities_and_entitlements.sql', '0004_biometrics_access_and_audit.sql', '0005_notifications.sql',
        '0006_row_security_and_grants.sql', '0007_organization_provisioning.sql',
        '0008_initial_administrator_enrollment.sql')
    $lastIndex = $ThroughMigration - 1
    if ($manifest.Count -lt $ThroughMigration -or
        ($manifest[0..$lastIndex] -join '|') -cne ($expectedNames[0..$lastIndex] -join '|')) {
        throw 'The requested migrations must be enabled in order.'
    }
    $runner = Join-Path $cluster 'Invoke-Migrations.ps1'
    $migrations = Join-Path $cluster 'migrations'
    Copy-Item -LiteralPath database/Invoke-Migrations.ps1 -Destination $runner
    New-Item -ItemType Directory -Path $migrations | Out-Null
    foreach ($name in $manifest[0..$lastIndex]) {
        Copy-Item -LiteralPath (Join-Path database/migrations $name) -Destination $migrations
    }
    $historyQuery = 'SELECT row_to_json(h) FROM faceaccess.schema_migrations h ORDER BY version'
    $fixtures = @{
        2 = 'tests/database/tenant_identity_and_sessions.sql'
        3 = 'tests/database/facilities_and_entitlements.sql'
        4 = 'tests/database/biometrics_access_and_audit.sql'
        5 = 'tests/database/notifications.sql'
        6 = 'tests/database/row_security_catalog.sql'
    }
    $previousHistory = @()
    foreach ($version in 2..$ThroughMigration) {
        ConvertTo-Json -InputObject $manifest[0..($version - 1)] |
            Set-Content -LiteralPath (Join-Path $migrations 'manifest.json') -Encoding utf8
        & $runner -Database $database -Psql $psql
        $firstHistory = @(Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c', $historyQuery)))
        & $runner -Database $database -Psql $psql
        $rerunHistory = @(Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c', $historyQuery)))
        if ($firstHistory.Count -ne $version -or ($firstHistory -join '|') -cne ($rerunHistory -join '|') -or
            ($previousHistory.Count -gt 0 -and
                ($firstHistory[0..($previousHistory.Count - 1)] -join '|') -cne ($previousHistory -join '|'))) {
            throw 'Migration application or rerun changed existing history or recorded an unexpected version.'
        }
        $previousHistory = $rerunHistory
        Write-Host "Migrations through $('{0:D4}' -f $version) recorded exactly once with unchanged history on rerun."
        if ($fixtures.ContainsKey($version)) {
            Invoke-Pg psql ($adminConnection + @('-f', $fixtures[$version]))
        }
        if ($version -eq 6) {
            foreach ($service in @('runtime', 'authentication', 'provisioning', 'notification', 'retention', 'probe')) {
                $login = "fa_rls_$service"
                $password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
                [IO.File]::AppendAllLines($passFile, [string[]]@(
                    ('127.0.0.1:{0}:{1}:{2}:{3}' -f $port, $database, $login, $password)
                ), [Text.Encoding]::ASCII)
                "CREATE ROLE $login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '$password';" |
                    & $psql @adminConnection -q -f - 2>$null
                $loginExit = $LASTEXITCODE
                Remove-Variable password
                if ($loginExit -ne 0) { throw 'Temporary security test login setup failed.' }

                if ($service -ne 'probe') {
                    Invoke-Pg psql ($adminConnection + @('-c',
                        "GRANT faceaccess_$service TO $login WITH INHERIT TRUE, SET FALSE, ADMIN FALSE"))
                    Invoke-Pg psql ($adminConnection + @('-U', $login, '-v', "service_role=faceaccess_$service",
                        '-f', 'tests/database/row_security_service.sql'))
                }
            }
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/row_security_fixture.sql'))
            Invoke-Pg psql ($adminConnection + @('-U', 'fa_rls_probe', '-f', 'tests/database/row_security_probe.sql'))
        }
        if ($version -eq 7) {
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/provisioning_fixture.sql'))
            foreach ($service in @('runtime', 'authentication', 'notification', 'retention')) {
                Invoke-Pg psql ($adminConnection + @('-U', "fa_rls_$service", '-f', 'tests/database/provisioning_unauthorized.sql'))
            }
            Invoke-Pg psql ($adminConnection + @('-U', 'fa_rls_provisioning', '-f', 'tests/database/provisioning_authorized.sql'))
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/provisioning_assertions.sql'))
        }
        if ($version -eq 8) {
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/enrollment_fixture.sql'))
            Invoke-Pg psql ($adminConnection + @('-U', 'fa_rls_probe', '-f', 'tests/database/enrollment_audit_probe.sql'))
            Invoke-Pg psql ($adminConnection + @('-U', 'fa_rls_provisioning', '-f', 'tests/database/enrollment_seed.sql'))
            $enrollmentIds = Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c',
                "SELECT jsonb_object_agg(o.slug, jsonb_build_object('org',o.organization_id,'user',u.user_id)) FROM faceaccess.organization o JOIN faceaccess.app_user u USING (organization_id)"))
            if (($enrollmentIds | ConvertFrom-Json -AsHashtable).Count -ne 6) { throw 'Unexpected enrollment fixture identities.' }
            $enrollmentConnection = $adminConnection + @('-v', "enrollment_ids=$enrollmentIds")
            Invoke-Pg psql ($enrollmentConnection + @('-U', 'fa_rls_provisioning', '-f', 'tests/database/enrollment_authorize.sql'))
            Invoke-Pg psql ($enrollmentConnection + @('-f', 'tests/database/enrollment_negative_fixtures.sql'))
            foreach ($service in @('runtime', 'authentication', 'provisioning', 'notification', 'retention')) {
                Invoke-Pg psql ($enrollmentConnection + @('-U', "fa_rls_$service", '-f', 'tests/database/enrollment_unauthorized.sql'))
            }
            Invoke-Pg psql ($enrollmentConnection + @('-U', 'fa_rls_authentication', '-f', 'tests/database/enrollment_authentication.sql'))
            Invoke-Pg psql ($enrollmentConnection + @('-U', 'fa_rls_provisioning', '-f', 'tests/database/enrollment_reapproval.sql'))
            Invoke-EnrollmentRace $adminConnection $enrollmentIds
            Invoke-Pg psql ($enrollmentConnection + @('-f', 'tests/database/enrollment_assertions.sql'))
        }
    }
}
finally {
    try {
        if ($startAttempted) {
            if (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid')) {
                Invoke-Pg pg_ctl @('-D', $data, '-m', 'fast', '-w', '-t', '30', 'stop')
            }
            & (Join-Path $PostgresBin 'pg_ctl.exe') -D $data status
            if ($LASTEXITCODE -ne 3) { throw 'Temporary PostgreSQL shutdown could not be verified.' }
            $shutdownVerified = $true
        }
    }
    finally {
        Get-ChildItem Env: | Where-Object Name -match '^PG' | ForEach-Object {
            Remove-Item -LiteralPath ('Env:' + $_.Name)
        }
        foreach ($entry in $savedEnvironment) { Set-Item -LiteralPath ('Env:' + $entry.Name) -Value $entry.Value }
        Pop-Location
        foreach ($path in @($passwordFile, $passFile)) {
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
        }
        if ((-not $startAttempted -or $shutdownVerified) -and (Test-Path -LiteralPath $cluster)) {
            $resolvedCluster = (Resolve-Path -LiteralPath $cluster).Path
            if ([IO.Path]::GetDirectoryName($resolvedCluster) -ne $tempRoot -or
                [IO.Path]::GetFileName($resolvedCluster) -notmatch '^faceaccess-pg-test-[0-9a-f]{32}$') {
                throw 'Temporary cleanup target did not match the disposable cluster path.'
            }
            Remove-Item -LiteralPath $resolvedCluster -Recurse -Force
            Write-Host 'Disposable PostgreSQL cluster directory and credentials removed.'
        }
    }
}
