#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PostgresBin,
    [ValidateSet(2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35)][int]$ThroughMigration = 2,
    [string]$ActivationPython,
    [switch]$CredentialConstraintsOnly,
    [switch]$FlowConstraintsOnly,
    [switch]$OriginalBindingOnly,
    [switch]$IdentityChallengeOnly,
    [switch]$FlowClaimsOnly,
    [switch]$PasswordProofOnly,
    [switch]$FirstCounterOnly,
    [switch]$ConcurrentActivationOnly,
    [switch]$RollbackReconciliationOnly,
    [switch]$CancellationCleanupOnly,
    [switch]$AuditIsolationOnly,
    [switch]$ServiceContextOnly,
    [switch]$ActivationBrowserOnly,
    [switch]$ActivationRuntimeOnly,
    [switch]$ActivationEndToEndOnly,
    [switch]$AdministratorLoginOnly,
    [switch]$AdministratorAcceptance,
    [switch]$RoleAdministrationOnly,
    [switch]$RoleAdministrationAcceptance,
    [switch]$UserManagementOnly,
    [switch]$UserManagementAcceptance,
    [switch]$UserManagementApiSmoke,
    [switch]$UserManagementApiAcceptance,
    [switch]$FacilityManagementOnly,
    [switch]$FacilityManagementAcceptance,
    [switch]$SubscriptionManagementOnly,
    [switch]$SubscriptionManagementAcceptance,
    [switch]$PermissionManagementOnly,
    [switch]$PermissionManagementAcceptance,
    [switch]$DeviceManagementOnly,
    [switch]$DeviceManagementAcceptance,
    [switch]$BiometricManagementOnly,
    [switch]$BiometricManagementAcceptance,
    [switch]$TerminalPasswordOnly,
    [switch]$TerminalPasswordAcceptance,
    [switch]$AccessDecisionOnly,
    [switch]$AccessDecisionAcceptance,
    [switch]$HistoryOnly,
    [switch]$HistoryAcceptance,
    [switch]$AccessStatisticsOnly,
    [switch]$AccessStatisticsAcceptance,
    [switch]$FacialEnrollmentOnly,
    [switch]$FacialEnrollmentAcceptance,
    [switch]$FacialRecognitionOnly,
    [switch]$RecognitionPipelineOnly,
    [ValidateSet('acceptance','benchmark','benchmark-1000')][string]$RecognitionConsolidated,
    [switch]$BiometricAuthorizationOnly,
    [switch]$BiometricAuthorizationAcceptance,
    [switch]$GateCommandOnly,
    [switch]$ManualGateOnly,
    [switch]$GateOutcomeOnly,
    [switch]$GateHistoryOnly,
    [ValidateSet('90','91','92','93','94','95','96','97','98','99','100','101','102','103','104','105','106','107','108','109','110','111','112','113','114','115','combined','combined-93-95','combined-96-98','combined-99-100','combined-101-105','combined-103-105','combined-106-110','combined-111-115')][string]$AccessControlAcceptance,
    [ValidateSet(66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 115, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133)][int]$BrowserStep,
    [switch]$BrowserRegressions,
    [switch]$LocalDemo,
    [switch]$DemoSmoke,
    [switch]$RestoreQuarantineOnly,
    [switch]$DemoVerify,
    [int]$DemoAdministratorPort,
    [string]$PilotApprovalFile,
    [string]$SoftwareControllerExecutable
)

$ErrorActionPreference = 'Stop'
if ($RestoreQuarantineOnly -and ($ThroughMigration -ne 35 -or $BrowserStep -or $BrowserRegressions -or
        $LocalDemo -or -not $AdministratorLoginOnly -or -not $GateHistoryOnly)) {
    throw 'The isolated 156 restore requires its own disposable 0035 run without application workers.'
}
if ($AccessControlAcceptance -and (-not $GateHistoryOnly -or $ThroughMigration -lt 31 -or ($AccessControlAcceptance -in '108','110','115','combined-106-110','combined-111-115' -and $ThroughMigration -lt 32) -or $BrowserStep -or $LocalDemo)) {
    throw 'Access control acceptance requires the disposable gate history profile through at least migration 0031.'
}
if ($SoftwareControllerExecutable -and (-not $GateOutcomeOnly -or $ThroughMigration -ne 28)) {
    throw 'Software controller acceptance requires the disposable gate outcome profile.'
}
if ($LocalDemo -and ($ThroughMigration -notin 31,32,34 -or -not $GateHistoryOnly -or $BrowserStep)) {
    throw 'The isolated demo requires the complete gate history migration prefix and no browser checkpoint.'
}
if (($DemoSmoke -or $DemoVerify) -and -not $LocalDemo) { throw 'Demo checks require the isolated demo profile.' }
if ($PilotApprovalFile -and (-not $LocalDemo -or $DemoSmoke -or $DemoVerify -or $DemoAdministratorPort)) {
    throw 'The physical pilot requires the attended disposable profile.'
}
$focusedSuites = @($CredentialConstraintsOnly, $FlowConstraintsOnly, $OriginalBindingOnly, $IdentityChallengeOnly, $FlowClaimsOnly, $PasswordProofOnly, $FirstCounterOnly, $ConcurrentActivationOnly, $RollbackReconciliationOnly, $CancellationCleanupOnly, $AuditIsolationOnly, $ServiceContextOnly, $ActivationBrowserOnly, $ActivationRuntimeOnly, $ActivationEndToEndOnly, $AdministratorLoginOnly) | Where-Object { $_ }
if ($AdministratorAcceptance -and -not $AdministratorLoginOnly) { throw 'Administrator acceptance requires -AdministratorLoginOnly.' }
if ($RoleAdministrationAcceptance -and -not $RoleAdministrationOnly) { throw 'Role administration acceptance requires -RoleAdministrationOnly.' }
if ($UserManagementAcceptance -and -not $UserManagementOnly) { throw 'User management acceptance requires -UserManagementOnly.' }
if ($UserManagementApiSmoke -and (-not $UserManagementOnly -or $UserManagementAcceptance)) {
    throw 'User management API smoke requires -UserManagementOnly and runs separately from database acceptance.'
}
if ($UserManagementApiAcceptance -and (-not $UserManagementOnly -or $UserManagementAcceptance -or $UserManagementApiSmoke)) {
    throw 'User management API acceptance requires -UserManagementOnly and runs as one suite.'
}
if ([bool]$RoleAdministrationOnly -ne ($ThroughMigration -ge 12) -or
    ($RoleAdministrationOnly -and (-not $AdministratorLoginOnly -or $AdministratorAcceptance))) {
    throw 'Migrations 0012 and later require -AdministratorLoginOnly -RoleAdministrationOnly.'
}
if ([bool]$UserManagementOnly -ne ($ThroughMigration -eq 13) -or ($UserManagementOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0013 requires -UserManagementOnly and the isolated administrator harness.'
}
if ([bool]$FacilityManagementOnly -ne ($ThroughMigration -eq 14) -or ($FacilityManagementOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0014 requires -FacilityManagementOnly and the isolated administrator harness.'
}
if ($FacilityManagementAcceptance -and -not $FacilityManagementOnly) {
    throw 'Facility management acceptance requires -FacilityManagementOnly.'
}
if ([bool]$SubscriptionManagementOnly -ne ($ThroughMigration -eq 15) -or ($SubscriptionManagementOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0015 requires -SubscriptionManagementOnly and the isolated administrator harness.'
}
if ($SubscriptionManagementAcceptance -and -not $SubscriptionManagementOnly) {
    throw 'Subscription management acceptance requires -SubscriptionManagementOnly.'
}
if ([bool]$PermissionManagementOnly -ne ($ThroughMigration -eq 16) -or ($PermissionManagementOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0016 requires -PermissionManagementOnly and the isolated administrator harness.'
}
if ($PermissionManagementAcceptance -and -not $PermissionManagementOnly) {
    throw 'Permission management acceptance requires -PermissionManagementOnly.'
}
if ([bool]$DeviceManagementOnly -ne ($ThroughMigration -eq 17) -or ($DeviceManagementOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0017 requires -DeviceManagementOnly and the isolated administrator harness.'
}
if ($DeviceManagementAcceptance -and -not $DeviceManagementOnly) {
    throw 'Device management acceptance requires -DeviceManagementOnly.'
}
if ([bool]$BiometricManagementOnly -ne ($ThroughMigration -eq 18) -or ($BiometricManagementOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0018 requires -BiometricManagementOnly and the isolated administrator harness.'
}
if ($BiometricManagementAcceptance -and -not $BiometricManagementOnly) {
    throw 'Biometric management acceptance requires -BiometricManagementOnly.'
}
if ([bool]$TerminalPasswordOnly -ne ($ThroughMigration -eq 19) -or ($TerminalPasswordOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0019 requires -TerminalPasswordOnly and the isolated administrator harness.'
}
if ($TerminalPasswordAcceptance -and -not $TerminalPasswordOnly) {
    throw 'Terminal password acceptance requires -TerminalPasswordOnly.'
}
if ([bool]$AccessDecisionOnly -ne ($ThroughMigration -eq 20) -or ($AccessDecisionOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0020 requires -AccessDecisionOnly and the isolated administrator harness.'
}
if ($AccessDecisionAcceptance -and -not $AccessDecisionOnly) {
    throw 'Access decision acceptance requires -AccessDecisionOnly.'
}
if ([bool]$HistoryOnly -ne ($ThroughMigration -eq 21) -or ($HistoryOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0021 requires -HistoryOnly and the isolated administrator harness.'
}
if ($HistoryAcceptance -and -not $HistoryOnly) {
    throw 'History acceptance requires -HistoryOnly.'
}
if ([bool]$AccessStatisticsOnly -ne ($ThroughMigration -eq 22) -or ($AccessStatisticsOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0022 requires -AccessStatisticsOnly and the isolated administrator harness.'
}
if ($AccessStatisticsAcceptance -and -not $AccessStatisticsOnly) {
    throw 'Access statistics acceptance requires -AccessStatisticsOnly.'
}
if ([bool]$FacialEnrollmentOnly -ne ($ThroughMigration -eq 23) -or ($FacialEnrollmentOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0023 requires -FacialEnrollmentOnly and the isolated administrator harness.'
}
if ($FacialEnrollmentAcceptance -and -not $FacialEnrollmentOnly) {
    throw 'Facial enrollment acceptance requires -FacialEnrollmentOnly.'
}
if ([bool]$FacialRecognitionOnly -ne ($ThroughMigration -eq 24) -or ($FacialRecognitionOnly -and $RoleAdministrationAcceptance)) {
    throw 'Migration 0024 requires -FacialRecognitionOnly and the isolated administrator harness.'
}
if ($RecognitionPipelineOnly -and -not $FacialRecognitionOnly) {
    throw 'Recognition pipeline testing requires -FacialRecognitionOnly.'
}
if ($RecognitionConsolidated -and (-not $FacialRecognitionOnly -or $RecognitionPipelineOnly)) {
    throw 'Recognition acceptance and benchmarking require -FacialRecognitionOnly.'
}
if ([bool]$BiometricAuthorizationOnly -ne ($ThroughMigration -ge 25) -or
    ($BiometricAuthorizationOnly -and $RoleAdministrationAcceptance) -or
    ($BiometricAuthorizationAcceptance -and -not $BiometricAuthorizationOnly)) {
    throw 'Migrations 0025 and later require -BiometricAuthorizationOnly and the isolated administrator harness.'
}
if ([bool]$GateCommandOnly -ne ($ThroughMigration -eq 26) -or ($GateCommandOnly -and $BiometricAuthorizationAcceptance)) {
    throw 'Gate command checks require migration 0026 and run separately from biometric acceptance.'
}
if ([bool]$ManualGateOnly -ne ($ThroughMigration -eq 27) -or ($ManualGateOnly -and $BiometricAuthorizationAcceptance)) {
    throw 'Manual gate checks require migration 0027 and run separately from biometric acceptance.'
}
if ([bool]$GateOutcomeOnly -ne ($ThroughMigration -eq 28) -or ($GateOutcomeOnly -and $BiometricAuthorizationAcceptance)) {
    throw 'Gate outcome checks require migration 0028 and run separately from biometric acceptance.'
}
if ([bool]$GateHistoryOnly -ne ($ThroughMigration -ge 29) -or ($GateHistoryOnly -and $BiometricAuthorizationAcceptance)) {
    throw 'Gate history checks require migration 0029 or later and run separately from biometric acceptance.'
}
if ($BrowserStep -eq 75 -and $ThroughMigration -lt 30) { throw 'Notification preference checks require migration 0030.' }
if ($BrowserStep -eq 76 -and $ThroughMigration -lt 31) { throw 'Notification delivery checks require migration 0031.' }
if ($BrowserStep -eq 77 -and $BrowserRegressions -and $ThroughMigration -lt 31) {
    throw 'The Steps 75–77 regression package requires migration 0031.'
}
if (($BrowserStep -ge 121) -and $ThroughMigration -lt 34) {
    throw 'Use migration 0034 for current browser profiles from 121 onward.'
}
if ($BrowserStep -ge 120 -and $ThroughMigration -lt 33) {
    throw 'The current frontend package requires migration 0033.'
}
if ($BrowserStep -and -not $GateHistoryOnly) {
    throw 'Browser acceptance uses the isolated migration 0029 harness.'
}
if ($BrowserRegressions -and $BrowserStep -notin @(71, 74, 77, 78, 120, 125, 128, 133)) {
    throw 'Final administration regressions require BrowserStep 71, 74, 77, 78, 120, 125, 128 or 133.'
}
if ($focusedSuites.Count -gt 1) {
    throw 'Select one focused acceptance suite at a time.'
}
if ([bool]$AdministratorLoginOnly -ne ($ThroughMigration -ge 10)) {
    throw 'Migration 0010 uses the dedicated administrator login suite.'
}
if ($focusedSuites.Count -gt 0 -and -not $AdministratorLoginOnly -and $ThroughMigration -ne 9) {
    throw 'Activation acceptance tests require the migration 0009 prefix.'
}
$fullActivationSuite = $ThroughMigration -eq 9 -and $focusedSuites.Count -eq 0
if ($fullActivationSuite -or $ConcurrentActivationOnly -or $RollbackReconciliationOnly -or $CancellationCleanupOnly -or $AuditIsolationOnly -or $ServiceContextOnly -or $ActivationBrowserOnly -or $ActivationRuntimeOnly -or $ActivationEndToEndOnly -or $AdministratorLoginOnly) {
    if (-not $ActivationPython) { throw 'Specify the Python executable with the pinned activation test dependencies.' }
    $ActivationPython = (Resolve-Path -LiteralPath $ActivationPython).Path
}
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

function New-ActivationTestLogins([hashtable]$Roles) {
    foreach ($entry in $Roles.GetEnumerator()) {
        $login = "fa_step43_$($entry.Key)"
        $password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
        [IO.File]::AppendAllLines($passFile, [string[]]@(
            ('127.0.0.1:{0}:{1}:{2}:{3}' -f $port, $database, $login, $password)
        ), [Text.Encoding]::ASCII)
        "CREATE ROLE $login LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '$password'; GRANT $($entry.Value) TO $login WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;" |
            & $psql @adminConnection -q -f - 2>$null
        $loginExit = $LASTEXITCODE
        Remove-Variable password
        if ($loginExit -ne 0) { throw 'Temporary activation test login setup failed.' }
    }
}

function New-ActivationOnboardingTestLogins {
    New-ActivationTestLogins @{
        provisioning = 'faceaccess_provisioning'
        authentication = 'faceaccess_authentication'
    }
}

function Invoke-ActivationConcurrency {
    & $ActivationPython -B tests/database/activation_concurrency.py $port $admin
    if ($LASTEXITCODE -ne 0) { throw 'A10 activation concurrency integration failed.' }
}

function Invoke-ActivationRollback {
    & $ActivationPython -B tests/database/activation_rollback.py $port $admin
    if ($LASTEXITCODE -ne 0) { throw 'A11 activation rollback and reconciliation integration failed.' }
}

function Invoke-ActivationCancellationCleanup {
    New-ActivationTestLogins @{ retention = 'faceaccess_retention' }
    & $ActivationPython -B tests/database/activation_cancellation_cleanup.py $port $admin
    if ($LASTEXITCODE -ne 0) { throw 'A12 cancellation and cleanup integration failed.' }
}

function Invoke-ActivationAuditIsolation {
    & $ActivationPython -B tests/database/activation_audit_isolation.py $port $admin
    if ($LASTEXITCODE -ne 0) { throw 'A13 audit and role isolation integration failed.' }
}

function Invoke-ActivationServiceContext {
    New-ActivationTestLogins @{
        runtime = 'faceaccess_runtime'
        notification = 'faceaccess_notification'
    }
    & $ActivationPython -B tests/database/activation_service_context.py $port $admin
    if ($LASTEXITCODE -ne 0) { throw 'A04 service and tenant context integration failed.' }
}

function Assert-MigrationRejected([string]$Reason) {
    $output = @()
    $rejected = $false
    try {
        & $runner -Database $database -Psql $psql 2>&1 | ForEach-Object { $output += "$_" }
    }
    catch {
        $rejected = $_.Exception.Message -like 'Migration runner failed*'
    }
    if (-not $rejected -or -not ($output | Select-String -Pattern $Reason)) {
        throw "Migration did not reject the expected isolated fixture failure: $Reason"
    }
}

function Test-MigrationRunner([string[]]$History) {
    $copy = Join-Path $migrations $manifest[0]
    Add-Content -LiteralPath $copy -Value '-- Intentional isolated checksum drift'
    try { Assert-MigrationRejected 'Migration history does not match the manifest prefix' }
    finally { Copy-Item -LiteralPath (Join-Path database/migrations $manifest[0]) -Destination $copy -Force }

    $fixture = '0010_runner_fixture.sql'
    $fixturePath = Join-Path $migrations $fixture
    ConvertTo-Json -InputObject @($manifest[0..8] + $fixture) |
        Set-Content -LiteralPath (Join-Path $migrations 'manifest.json') -Encoding utf8
    foreach ($fault in @(
        @{ Sql = 'SELECT 1/0;'; Error = 'division by zero' },
        @{ Sql = 'COMMIT;'; Error = 'transaction commands|invalid transaction termination|cannot commit' }
    )) {
        Set-Content -LiteralPath $fixturePath -Encoding utf8 -Value "CREATE TABLE faceaccess.runner_fixture (id int); $($fault.Sql)"
        Assert-MigrationRejected $fault.Error
        $after = @(Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c', $historyQuery)))
        $object = Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c',
            "SELECT to_regclass('faceaccess.runner_fixture') IS NULL"))
        if (($after -join '|') -cne ($History -join '|') -or "$object" -ne 't') {
            throw 'Rejected runner fixture left schema or migration history changes.'
        }
    }
    Set-Content -LiteralPath $fixturePath -Encoding utf8 -Value @'
CREATE TABLE faceaccess.runner_fixture (id int);
SELECT pg_sleep(1);
'@
    $jobs = @()
    try {
        for ($i = 0; $i -lt 2; $i++) {
            $jobs += Start-Job -ArgumentList $runner, $database, $psql -ScriptBlock {
                param($RunnerPath, $Target, $PsqlPath)
                $ErrorActionPreference = 'Stop'
                & $RunnerPath -Database $Target -Psql $PsqlPath 2>&1 | ForEach-Object { "$_" }
            }
        }
        $null = Wait-Job -Job $jobs -Timeout 15
        if (@($jobs | Where-Object State -ne 'Completed').Count) { throw 'Parallel migration runners did not finish.' }
        $results = @($jobs | Receive-Job)
        if (@($results | Select-String -SimpleMatch "Applying $fixture").Count -ne 1 -or
            @($results | Select-String -SimpleMatch 'No pending migrations').Count -ne 1) {
            throw 'Parallel migration runners did not serialize the same pending migration.'
        }
    }
    finally {
        foreach ($job in $jobs) { Remove-Job -Job $job -Force }
    }
    Write-Host 'Verified checksum drift, SQL error and transaction-escape rollback, and concurrent migration runners.'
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
    if ($LocalDemo) {
        $account = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = Get-Acl -LiteralPath $cluster
        $acl.SetAccessRuleProtection($true, $false)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($account, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.SetAccessRule($rule)
        Set-Acl -LiteralPath $cluster -AclObject $acl
    }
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
    $deploymentTls = $LocalDemo -and $DemoVerify -and $env:FACEACCESS_TEST_PROFILE -eq '162'
    if ($deploymentTls) {
        & $ActivationPython -B tests/database/database_release.py init $cluster
        if ($LASTEXITCODE) { throw 'Disposable TLS setup failed.' }
        $env:PGSSLMODE = 'verify-full'
        $env:PGSSLROOTCERT = Join-Path $data 'server.crt'
        $env:PGGSSENCMODE = 'disable'
    }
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
    foreach ($bootstrap in @('01_create_roles.sql', '02_database_privileges.sql')) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database", '-f', "database/bootstrap/$bootstrap"))
    }
    if ($fullActivationSuite) {
        Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/role_bootstrap.sql'))
    }
    if ($ThroughMigration -ge 7) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/04_provisioning_routine_owner.sql'))
    }
    if ($ThroughMigration -ge 8) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/05_initial_admin_enrollment_owners.sql'))
    }
    if ($ThroughMigration -ge 9) {
        if ($identityParts[2] -ne '17.12' -and $identityParts[2] -notlike '17.12 *') {
            throw 'Step 43 acceptance requires PostgreSQL 17.12.'
        }
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/06_initial_admin_activation_roles.sql'))
    }

    if ($AdministratorLoginOnly) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/07_administrator_login_roles.sql'))
    }
    if ($RoleAdministrationOnly) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/08_role_administration_roles.sql'))
    }
    if ($ThroughMigration -ge 13) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/09_user_management_roles.sql'))
    }
    if ($ThroughMigration -ge 14) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/10_facility_management_roles.sql'))
    }
    if ($ThroughMigration -ge 15) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/11_subscription_management_roles.sql'))
    }
    if ($ThroughMigration -ge 16) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/12_permission_management_roles.sql'))
    }
    if ($ThroughMigration -ge 17) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/13_device_management_roles.sql'))
    }
    if ($ThroughMigration -ge 18) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/14_biometric_management_roles.sql'))
    }
    if ($ThroughMigration -ge 19) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/15_terminal_password_roles.sql'))
    }
    if ($ThroughMigration -ge 20) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/16_access_decision_roles.sql'))
    }

    if ($ThroughMigration -ge 21) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/17_history_reader_roles.sql'))
    }

    if ($ThroughMigration -ge 22) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/18_access_statistics_owner.sql'))
    }

    if ($ThroughMigration -ge 23) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/19_facial_enrollment_roles.sql'))
    }

    if ($ThroughMigration -ge 24) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/20_facial_recognition_roles.sql'))
    }

    if ($BiometricAuthorizationOnly) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/21_biometric_authorization_roles.sql'))
    }
    if ($ThroughMigration -ge 26) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/22_gate_command_roles.sql'))
    }
    if ($ThroughMigration -ge 27) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/23_manual_gate_roles.sql'))
    }
    if ($ThroughMigration -ge 28) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/24_gate_outcome_roles.sql'))
    }
    if ($GateHistoryOnly) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database",
            '-f', 'database/bootstrap/25_gate_history_roles.sql'))
    }
    if ($ThroughMigration -ge 30) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database", '-f', 'database/bootstrap/26_notification_preferences_roles.sql'))
    }
    if ($ThroughMigration -ge 31) {
        Invoke-Pg psql ($adminConnection + @('-v', "faceaccess_database=$database", '-f', 'database/bootstrap/27_notification_delivery_roles.sql'))
    }

    if ($ThroughMigration -eq 35) {
        if (-not $RestoreQuarantineOnly -and ($BrowserStep -ne 121 -or $BrowserRegressions)) { throw '0035 requires the isolated Step 121 harness' }
        Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/bootstrap_lifecycle.sql'))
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
        '0008_initial_administrator_enrollment.sql', '0009_initial_administrator_activation.sql',
        '0010_administrator_login.sql', '0011_administrator_login_live_expiry.sql', '0012_tenant_role_administration.sql',
        '0013_tenant_user_management.sql', '0014_tenant_facility_management.sql', '0015_tenant_subscription_management.sql',
        '0016_tenant_permission_management.sql', '0017_tenant_device_management.sql', '0018_tenant_biometric_management.sql',
        '0019_terminal_password_authentication.sql', '0020_terminal_access_decisions.sql', '0021_administrator_history.sql',
        '0022_access_statistics.sql', '0023_facial_enrollment.sql', '0024_facial_recognition_reads.sql',
        '0025_isolated_biometric_access.sql', '0026_isolated_gate_commands.sql', '0027_isolated_manual_gate_commands.sql',
        '0028_isolated_gate_outcomes.sql', '0029_isolated_gate_history.sql', '0030_notification_preferences.sql', '0031_notification_delivery.sql', '0032_notification_reminders.sql', '0033_operator_sessions.sql', '0034_organization_profile.sql')
    if ($ThroughMigration -eq 35) {
        $manifest += '0035_isolated_lifecycle.sql'
        $expectedNames += '0035_isolated_lifecycle.sql'
    }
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
    $previousPolicies = @()
    $policyQuery = "SELECT row_to_json(p) FROM pg_policies p WHERE schemaname = 'faceaccess' ORDER BY tablename, policyname"
    if ($fullActivationSuite) {
        ConvertTo-Json -InputObject @($manifest[0]) |
            Set-Content -LiteralPath (Join-Path $migrations 'manifest.json') -Encoding utf8
        Assert-MigrationRejected 'vector'
        $historyAbsent = Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c',
            "SELECT to_regclass('faceaccess.schema_migrations') IS NULL"))
        if ("$historyAbsent" -ne 't') { throw 'Missing extension left a migration history relation.' }
    }
    $extensionBootstrap = $adminConnection + @('-v', "faceaccess_database=$database",
        '-f', 'database/bootstrap/03_provision_extensions.sql')
    Invoke-Pg psql $extensionBootstrap
    if ($fullActivationSuite) { Invoke-Pg psql $extensionBootstrap }
    # The focused frontend package verifies the established prefix and the new migration with safe rerun.
    $frontendPrefix = $BrowserStep -ge 120 -and $ThroughMigration -ge 33 -and $AdministratorLoginOnly
    $versions = if ($LocalDemo -or $RestoreQuarantineOnly) { @($ThroughMigration) } elseif ($frontendPrefix) { 32..$ThroughMigration } elseif ($AdministratorLoginOnly) { 9..$ThroughMigration } elseif ($focusedSuites.Count -gt 0 -and -not $CredentialConstraintsOnly) { @(9) } else { 2..$ThroughMigration }
    foreach ($version in $versions) {
        ConvertTo-Json -InputObject $manifest[0..($version - 1)] |
            Set-Content -LiteralPath (Join-Path $migrations 'manifest.json') -Encoding utf8
        if ($version -eq 9 -and ($fullActivationSuite -or $CredentialConstraintsOnly)) {
            Invoke-Pg psql ($adminConnection + @('-c', @'
INSERT INTO faceaccess.user_credential
    (organization_id, user_id, credential_type, mfa_secret_encrypted, mfa_key_ref, revoked_at)
SELECT organization_id, user_id, 'TOTP', decode('01', 'hex'), 'legacy-test-only', CURRENT_TIMESTAMP
FROM faceaccess.app_user ORDER BY user_id LIMIT 1
'@))
            Assert-MigrationRejected 'check constraint "activation_no_legacy_totp"'
            $afterRejection = @(Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c', $historyQuery)))
            $flowExists = Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c',
                "SELECT to_regclass('faceaccess_auth_internal.initial_admin_activation_flow') IS NOT NULL"))
            if (($afterRejection -join '|') -cne ($previousHistory -join '|') -or "$flowExists" -ne 'f') {
                throw 'Legacy TOTP did not reject migration 0009 with complete transactional rollback.'
            }
            Invoke-Pg psql ($adminConnection + @('-c',
                "DELETE FROM faceaccess.user_credential WHERE credential_type = 'TOTP' AND mfa_key_ref = 'legacy-test-only'"))
            Write-Host 'Verified legacy TOTP preflight rejects migration 0009 and preserves history.'
        }
        if ($deploymentTls) {
            & $ActivationPython -B tests/database/database_release.py migrate $cluster $admin $psql
            if ($LASTEXITCODE) { throw 'Disposable TLS migration test failed.' }
        }
        & $runner -Database $database -Psql $psql
        if ($RestoreQuarantineOnly) {
            & $ActivationPython -B tests/database/restore_acceptance.py $port $admin $PostgresBin $data
            if ($LASTEXITCODE) { throw 'Quarantined 0035 restore verification failed.' }
            return
        }
        if ($FlowConstraintsOnly) {
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_flow_constraints.sql'))
            continue
        }
        if ($OriginalBindingOnly) {
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_original_binding.sql'))
            continue
        }
        if ($IdentityChallengeOnly) {
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_identity_challenge.sql'))
            continue
        }
        if ($FlowClaimsOnly) {
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_flow_claims.sql'))
            continue
        }
        if ($PasswordProofOnly) {
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_password_proof.sql'))
            continue
        }
        if ($FirstCounterOnly) {
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_first_counter.sql'))
            continue
        }
        if ($ConcurrentActivationOnly) {
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
            }
            New-ActivationOnboardingTestLogins
            Invoke-ActivationConcurrency
            continue
        }
        if ($RollbackReconciliationOnly) {
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
            }
            New-ActivationOnboardingTestLogins
            Invoke-ActivationRollback
            continue
        }
        if ($CancellationCleanupOnly) {
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
            }
            New-ActivationOnboardingTestLogins
            Invoke-ActivationCancellationCleanup
            continue
        }
        if ($AuditIsolationOnly) {
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
            }
            New-ActivationOnboardingTestLogins
            Invoke-ActivationAuditIsolation
            continue
        }
        if ($ServiceContextOnly) {
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
                retention = 'faceaccess_retention'
            }
            New-ActivationOnboardingTestLogins
            Invoke-ActivationServiceContext
            continue
        }
        if ($ActivationBrowserOnly) {
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
            }
            New-ActivationOnboardingTestLogins
            & $ActivationPython -B tests/database/activation_browser_integration.py $port $admin
            if ($LASTEXITCODE -ne 0) { throw 'Step 43.7a activation browser integration failed.' }
            continue
        }
        if ($ActivationRuntimeOnly) {
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
            }
            New-ActivationOnboardingTestLogins
            & $ActivationPython -B tests/database/activation_runtime_integration.py $port $admin $PostgresBin
            if ($LASTEXITCODE -ne 0) { throw 'Step 43.7b activation runtime integration failed.' }
            continue
        }
        if ($ActivationEndToEndOnly) {
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
            }
            New-ActivationOnboardingTestLogins
            & $ActivationPython -B tests/database/activation_end_to_end.py $port $admin
            if ($LASTEXITCODE -ne 0) { throw 'Step 43.7c end-to-end activation integration failed.' }
            continue
        }
        if ($AdministratorLoginOnly) {
            $history = @(Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c', $historyQuery)))
            if ($version -eq 9 -or ($frontendPrefix -and $version -eq 32)) {
                $previousHistory = $history
                continue
            }
            if ($history.Count -ne $version -or (-not $LocalDemo -and ($previousHistory -join '|') -cne ($history[0..($version - 2)] -join '|'))) {
                throw 'Administrator login migration changed the prior migration history.'
            }
            & $runner -Database $database -Psql $psql
            $again = @(Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c', $historyQuery)))
            if (($history -join '|') -cne ($again -join '|')) { throw 'Administrator login migration rerun changed history.' }
            $previousHistory = $history
            if ($version -lt $ThroughMigration) { continue }
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
                login_password = 'faceaccess_login_password'
                login_mfa = 'faceaccess_login_mfa'
                login_session = 'faceaccess_login_session'
            }
            New-ActivationOnboardingTestLogins
            if ($RoleAdministrationOnly) {
                New-ActivationTestLogins @{ role_admin = 'faceaccess_role_admin' }
                if ($BiometricAuthorizationOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; bio_admin = 'faceaccess_bio_admin';
                        bio_evidence = 'faceaccess_bio_evidence'; bio_consent = 'faceaccess_bio_consent';
                        facility_admin = 'faceaccess_facility_admin'; permission_admin = 'faceaccess_permission_admin';
                        device_admin = 'faceaccess_device_admin'; device_identity = 'faceaccess_device_identity';
                        recognition_reader = 'faceaccess_recognition_reader'; biometric_authorization = 'faceaccess_biometric_authorization';
                        access_decision = 'faceaccess_access_decision' }
                    if ($GateCommandOnly -or $ManualGateOnly -or $GateOutcomeOnly -or $GateHistoryOnly) {
                        New-ActivationTestLogins @{ gate_simulator = 'faceaccess_gate_simulator';
                            terminal_setup = 'faceaccess_terminal_setup'; terminal_evidence = 'faceaccess_terminal_evidence';
                            terminal_verify = 'faceaccess_terminal_verify'; terminal_proof = 'faceaccess_terminal_proof';
                            subscription_admin = 'faceaccess_subscription_admin' }
                        if ($GateHistoryOnly) {
                            New-ActivationTestLogins @{ manual_gate = 'faceaccess_manual_gate'; manual_gate_simulator = 'faceaccess_manual_gate_simulator';
                                gate_outcome = 'faceaccess_gate_outcome'; gate_history = 'faceaccess_gate_history'; history_reader = 'faceaccess_history_reader' }
                            if ($AccessControlAcceptance) {
                                if ($AccessControlAcceptance -in '103','104','105','106','107','108','109','110','111','112','113','114','115','combined-101-105','combined-103-105','combined-106-110','combined-111-115') {
                                    New-ActivationTestLogins @{ notify_preferences = 'faceaccess_notify_preferences';
                                        notify_verify = 'faceaccess_notify_verify'; notify_history = 'faceaccess_notify_history';
                                        notify_delivery = 'faceaccess_notify_delivery'; notify_receipts = 'faceaccess_notify_receipts' }
                                }
                                if ($AccessControlAcceptance -in '113','114','115','combined-111-115') {
                                    New-ActivationTestLogins @{ face_enrollment_evidence = 'faceaccess_face_enrollment_evidence';
                                        face_enrollment = 'faceaccess_face_enrollment' }
                                }
                                & $ActivationPython -B tests/database/access_control_acceptance.py $port $admin $AccessControlAcceptance
                            } elseif ($BrowserStep -or $LocalDemo) {
                                if ($ThroughMigration -eq 35) {
                                    New-ActivationTestLogins @{transition='fa121_transition';gateway='fa121_gateway';
                                        supervisor='fa121_supervisor';reader='fa121_reader';
                                        fresh_device='faceaccess_device_identity';fresh_access='faceaccess_access_decision';
                                        fresh_capture='faceaccess_face_enrollment';fresh_gateway='fa121_gateway';legacy_delivery='faceaccess_notify_delivery'}
                                } elseif ($BrowserStep -eq 121) {
                                    $roles121 = @{}
                                    foreach ($purpose in @('issuer','gateway','supervisor','receipt')) {
                                        $role121 = "isolated121_$purpose"
                                        "CREATE ROLE $role121 NOLOGIN NOBYPASSRLS; GRANT CONNECT ON DATABASE faceaccess_role_test TO $role121;" |
                                            & $psql @adminConnection -q -f -
                                        if ($LASTEXITCODE) { throw 'Disposable barrier role failed.' }
                                        $roles121[$role121] = $role121
                                    }
                                    New-ActivationTestLogins $roles121
                                }
                                if ($ThroughMigration -ge 30) {
                                    New-ActivationTestLogins @{ notify_preferences = 'faceaccess_notify_preferences';
                                        notify_verify = 'faceaccess_notify_verify'; notify_history = 'faceaccess_notify_history' }
                                }
                                if ($ThroughMigration -ge 31) {
                                    New-ActivationTestLogins @{ notify_delivery = 'faceaccess_notify_delivery';
                                        notify_receipts = 'faceaccess_notify_receipts' }
                                }
                                if ($ThroughMigration -eq 35 -or $LocalDemo -or $BrowserStep -in 74,115,123,132 -or ($BrowserRegressions -and $BrowserStep -ge 74)) {
                                    New-ActivationTestLogins @{ face_enrollment_evidence = 'faceaccess_face_enrollment_evidence';
                                        face_enrollment = 'faceaccess_face_enrollment' }
                                }
                                if ($LocalDemo) {
                                    if ($PilotApprovalFile) {
                                        & $ActivationPython -B tests/database/physical_pilot.py $port $admin $PilotApprovalFile
                                    } else {
                                        $demoMode = if ($DemoVerify) { 'verify' } elseif ($DemoSmoke) { 'smoke' } else { 'interactive' }
                                        & $ActivationPython -B tests/database/local_demo.py $port $admin $DemoAdministratorPort $demoMode $PostgresBin
                                    }
                                    if ($LASTEXITCODE -ne 0) { throw 'Isolated application composition failed.' }
                                }
                                $browserSteps = @()
                                if ($ThroughMigration -eq 35) {
                                    & $ActivationPython -B tests/database/application_lifecycle.py $port $admin
                                    if ($LASTEXITCODE) { throw 'Application lifecycle verification failed.' }
                                } elseif ($BrowserStep) { $browserSteps += $BrowserStep }
                                if ($BrowserRegressions -and $BrowserStep -eq 133) {
                                    $browserSteps = @(133,120,123,128,131,132)
                                } elseif ($BrowserRegressions -and $BrowserStep -eq 128) {
                                    $browserSteps = @(121,127,128,67,120)
                                } elseif ($BrowserRegressions -and $BrowserStep -eq 125) {
                                    $browserSteps = @(66,67,120,121,122,123,124,125)
                                } elseif ($BrowserRegressions -and $BrowserStep -eq 120) {
                                    $browserSteps += @(66,67,69,70,71,72,73,115)
                                } elseif ($BrowserRegressions) { $browserSteps += @(66..($BrowserStep - 1)) }
                                foreach ($checkpoint in $browserSteps) {
                                    & $ActivationPython -B tests/database/administrator_web_acceptance.py $port $admin $checkpoint
                                    if ($LASTEXITCODE -ne 0) { throw "Browser acceptance failed at Step $checkpoint." }
                                }
                            } else {
                                & $ActivationPython -B tests/database/gate_history_acceptance.py $port $admin $PostgresBin
                            }
                        } elseif ($GateOutcomeOnly) {
                            New-ActivationTestLogins @{ manual_gate = 'faceaccess_manual_gate'; manual_gate_simulator = 'faceaccess_manual_gate_simulator';
                                gate_outcome = 'faceaccess_gate_outcome' }
                            if ($SoftwareControllerExecutable) {
                                New-ActivationTestLogins @{ software_gate = 'faceaccess_gate_simulator,faceaccess_manual_gate_simulator,faceaccess_gate_outcome' }
                                & $ActivationPython -B tests/database/software_controller_acceptance.py $port $admin $SoftwareControllerExecutable
                            } else {
                                & $ActivationPython -B tests/database/gate_outcome_acceptance.py $port $admin $PostgresBin
                                if ($LASTEXITCODE -ne 0) { throw 'Gate outcome acceptance failed.' }
                                & $ActivationPython -B tests/database/gate_command_smoke.py $port $admin --outcomes
                            }
                        } elseif ($ManualGateOnly) {
                            New-ActivationTestLogins @{ manual_gate = 'faceaccess_manual_gate'; manual_gate_simulator = 'faceaccess_manual_gate_simulator' }
                            & $ActivationPython -B tests/database/manual_gate_acceptance.py $port $admin $PostgresBin
                            if ($LASTEXITCODE -ne 0) { throw 'Manual gate command acceptance failed.' }
                            & $ActivationPython -B tests/database/gate_command_smoke.py $port $admin
                            if ($LASTEXITCODE -ne 0) { throw 'Automatic gate command compatibility failed.' }
                        } else {
                            & $ActivationPython -B tests/database/gate_command_smoke.py $port $admin $PostgresBin
                        }
                    } elseif ($BiometricAuthorizationAcceptance) {
                        & $ActivationPython -B tests/database/biometric_authorization_smoke.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/biometric_authorization_smoke.py $port $admin
                    }
                } elseif ($FacialRecognitionOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; bio_admin = 'faceaccess_bio_admin';
                        bio_evidence = 'faceaccess_bio_evidence'; bio_consent = 'faceaccess_bio_consent';
                        facility_admin = 'faceaccess_facility_admin'; device_admin = 'faceaccess_device_admin';
                        device_identity = 'faceaccess_device_identity'; recognition_reader = 'faceaccess_recognition_reader' }
                    if ($RecognitionConsolidated) {
                        & $ActivationPython -B tests/database/recognition_consolidated.py $port $admin $PostgresBin $RecognitionConsolidated
                    } elseif ($RecognitionPipelineOnly) {
                        & $ActivationPython -B tests/database/recognition_pipeline_smoke.py $port $admin
                    } else {
                        & $ActivationPython -B tests/database/facial_recognition_smoke.py $port $admin
                    }
                } elseif ($FacialEnrollmentOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; bio_admin = 'faceaccess_bio_admin';
                        bio_evidence = 'faceaccess_bio_evidence'; bio_consent = 'faceaccess_bio_consent';
                        face_enrollment_evidence = 'faceaccess_face_enrollment_evidence'; face_enrollment = 'faceaccess_face_enrollment' }
                    if ($FacialEnrollmentAcceptance) {
                        New-ActivationTestLogins @{ facility_admin = 'faceaccess_facility_admin'; permission_admin = 'faceaccess_permission_admin';
                            device_admin = 'faceaccess_device_admin'; device_identity = 'faceaccess_device_identity';
                            terminal_evidence = 'faceaccess_terminal_evidence'; terminal_setup = 'faceaccess_terminal_setup';
                            terminal_verify = 'faceaccess_terminal_verify'; terminal_proof = 'faceaccess_terminal_proof';
                            access_decision = 'faceaccess_access_decision' }
                        & $ActivationPython -B tests/database/facial_enrollment_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/facial_enrollment_smoke.py $port $admin
                    }
                } elseif ($AccessStatisticsOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; facility_admin = 'faceaccess_facility_admin';
                        history_reader = 'faceaccess_history_reader' }
                    if ($AccessStatisticsAcceptance) {
                        & $ActivationPython -B tests/database/access_statistics_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/access_statistics_smoke.py $port $admin
                    }
                } elseif ($HistoryOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; facility_admin = 'faceaccess_facility_admin';
                        history_reader = 'faceaccess_history_reader' }
                    if ($HistoryAcceptance) {
                        & $ActivationPython -B tests/database/history_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/history_smoke.py $port $admin
                    }
                } elseif ($AccessDecisionOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; facility_admin = 'faceaccess_facility_admin';
                        subscription_admin = 'faceaccess_subscription_admin'; permission_admin = 'faceaccess_permission_admin';
                        device_admin = 'faceaccess_device_admin'; device_identity = 'faceaccess_device_identity';
                        terminal_evidence = 'faceaccess_terminal_evidence'; terminal_setup = 'faceaccess_terminal_setup';
                        terminal_verify = 'faceaccess_terminal_verify'; terminal_proof = 'faceaccess_terminal_proof';
                        access_decision = 'faceaccess_access_decision' }
                    if ($AccessDecisionAcceptance) {
                        New-ActivationTestLogins @{ bio_admin = 'faceaccess_bio_admin' }
                        & $ActivationPython -B tests/database/access_decision_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/access_decision_smoke.py $port $admin
                    }
                } elseif ($TerminalPasswordOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; facility_admin = 'faceaccess_facility_admin';
                        device_admin = 'faceaccess_device_admin'; device_identity = 'faceaccess_device_identity';
                        terminal_evidence = 'faceaccess_terminal_evidence'; terminal_setup = 'faceaccess_terminal_setup';
                        terminal_verify = 'faceaccess_terminal_verify'; terminal_proof = 'faceaccess_terminal_proof' }
                    if ($TerminalPasswordAcceptance) {
                        New-ActivationTestLogins @{ subscription_admin = 'faceaccess_subscription_admin'; permission_admin = 'faceaccess_permission_admin';
                            bio_admin = 'faceaccess_bio_admin'; bio_evidence = 'faceaccess_bio_evidence'; bio_consent = 'faceaccess_bio_consent' }
                        & $ActivationPython -B tests/database/terminal_password_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/terminal_password_smoke.py $port $admin
                    }
                } elseif ($BiometricManagementOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; facility_admin = 'faceaccess_facility_admin';
                        bio_admin = 'faceaccess_bio_admin'; bio_evidence = 'faceaccess_bio_evidence'; bio_consent = 'faceaccess_bio_consent' }
                    if ($BiometricManagementAcceptance) {
                        New-ActivationTestLogins @{ subscription_admin = 'faceaccess_subscription_admin'; permission_admin = 'faceaccess_permission_admin';
                            device_admin = 'faceaccess_device_admin'; device_identity = 'faceaccess_device_identity' }
                        & $ActivationPython -B tests/database/biometric_management_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/biometric_management_smoke.py $port $admin
                    }
                } elseif ($DeviceManagementOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; facility_admin = 'faceaccess_facility_admin';
                        subscription_admin = 'faceaccess_subscription_admin'; permission_admin = 'faceaccess_permission_admin';
                        device_admin = 'faceaccess_device_admin'; device_identity = 'faceaccess_device_identity' }
                    if ($DeviceManagementAcceptance) {
                        & $ActivationPython -B tests/database/device_management_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/device_management_smoke.py $port $admin
                    }
                } elseif ($PermissionManagementOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; facility_admin = 'faceaccess_facility_admin';
                        subscription_admin = 'faceaccess_subscription_admin'; permission_admin = 'faceaccess_permission_admin' }
                    if ($PermissionManagementAcceptance) {
                        & $ActivationPython -B tests/database/permission_management_api_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/permission_management_api_smoke.py $port $admin
                    }
                } elseif ($SubscriptionManagementOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; facility_admin = 'faceaccess_facility_admin'; subscription_admin = 'faceaccess_subscription_admin' }
                    if ($SubscriptionManagementAcceptance) {
                        & $ActivationPython -B tests/database/subscription_management_api_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/subscription_management_api_smoke.py $port $admin
                    }
                } elseif ($FacilityManagementOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin'; facility_admin = 'faceaccess_facility_admin' }
                    if ($FacilityManagementAcceptance) {
                        & $ActivationPython -B tests/database/facility_management_api_acceptance.py $port $admin $PostgresBin
                    } else {
                        & $ActivationPython -B tests/database/facility_management_api_smoke.py $port $admin
                    }
                } elseif ($UserManagementOnly) {
                    New-ActivationTestLogins @{ user_admin = 'faceaccess_user_admin' }
                    if ($UserManagementApiAcceptance) {
                        & $ActivationPython -B tests/database/user_management_api_acceptance.py $port $admin $PostgresBin
                    } elseif ($UserManagementApiSmoke) {
                        & $ActivationPython -B tests/database/user_management_api_smoke.py $port $admin
                    } elseif ($UserManagementAcceptance) {
                        & $ActivationPython -B tests/database/user_management_acceptance.py $port $admin
                    } else {
                        & $ActivationPython -B tests/database/user_management_smoke.py $port $admin
                    }
                } elseif ($RoleAdministrationAcceptance) {
                    & $ActivationPython -B tests/database/role_administration_acceptance.py $port $admin $PostgresBin
                } else {
                    & $ActivationPython -B tests/database/role_administration_smoke.py $port $admin
                }
            } elseif ($AdministratorAcceptance) {
                & $ActivationPython -B tests/database/administrator_login_acceptance.py $port $admin $PostgresBin
            } else {
                & $ActivationPython -B tests/database/administrator_login_smoke.py $port $admin
            }
            if ($LASTEXITCODE -ne 0) { throw 'Administrator login integration failed.' }
            continue
        }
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
        if ($CredentialConstraintsOnly) {
            if ($version -eq 8) {
                Invoke-Pg psql ($adminConnection + @('-c', 'SET ROLE faceaccess_provisioning',
                    '-c', "SELECT * FROM faceaccess_api.provision_organization('A02 A', 'a02-a', 'Synthetic', 'Test', 'Admin', 'admin', gen_random_uuid())",
                    '-c', "SELECT * FROM faceaccess_api.provision_organization('A02 B', 'a02-b', 'Synthetic', 'Test', 'Admin', 'admin', gen_random_uuid())"))
            }
            if ($version -eq 9) {
                Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_credential_constraints.sql'))
            }
            continue
        }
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
            $previousPolicies = @(Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c', $policyQuery)))
        }
        if ($version -eq 9) {
            $currentPolicies = @(Invoke-Pg psql ($adminConnection + @('-A', '-t', '-c', $policyQuery)))
            foreach ($policy in $previousPolicies) {
                if ($currentPolicies -cnotcontains $policy) { throw 'An existing RLS policy definition changed.' }
            }
            New-ActivationTestLogins @{
                platform = 'faceaccess_activation_approval'
                password = 'faceaccess_admin_password_verifier'
                mfa = 'faceaccess_admin_mfa_verifier'
            }
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_catalog.sql'))
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_credential_constraints.sql'))
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_flow_constraints.sql'))
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_original_binding.sql'))
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_identity_challenge.sql'))
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_flow_claims.sql'))
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_password_proof.sql'))
            Invoke-Pg psql ($adminConnection + @('-f', 'tests/database/activation_first_counter.sql'))
            & $ActivationPython -B tests/database/activation_integration.py $port $admin
            if ($LASTEXITCODE -ne 0) { throw 'Activation integration failed.' }
            New-ActivationOnboardingTestLogins
            Invoke-ActivationConcurrency
            Invoke-ActivationRollback
            Invoke-ActivationCancellationCleanup
            Invoke-ActivationAuditIsolation
            Invoke-ActivationServiceContext
            Test-MigrationRunner $previousHistory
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
