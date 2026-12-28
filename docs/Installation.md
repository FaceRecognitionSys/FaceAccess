# Run the isolated Windows demonstration

This guide targets an ordinary Windows x64 test account. Allow a fresh temporary workspace and loopback networking. No hardware, cloud subscription, live database, real subject or external recipient is required. Review the source revision and use a dedicated shell without service credentials. The simulation creates and removes its own PostgreSQL instance.

## 1. Check prerequisites

Install trusted Windows builds using the institution's approved software channels. The verified tool profile uses Git 2.56.1, PowerShell 7.6.11, Python 3.11.9 x64, Node 22.20.0, npm 10.9.3, Chrome or compatible Chromium, PostgreSQL 17.12 with vector 1.0.0 and btree_gist 1.7 extension files available to those binaries. Native firmware tools are separate and optional. See [firmware prerequisites](../firmware/README.md).

From a fresh PowerShell 7 session, open the verified repository root. To create a separate checkout from a trusted local clone, run the following from that clone. Use a new destination. Record the exact reviewed commit before executing scripts.

```powershell
$revision = git rev-parse HEAD
$copy = Join-Path $env:TEMP ("faceaccess-source-" + [guid]::NewGuid())
git -c core.autocrlf=false clone --local --no-hardlinks --no-checkout . $copy
Set-Location -LiteralPath $copy
git -c core.autocrlf=false checkout --detach $revision
git status --short --branch
$PSVersionTable.PSVersion
py -3.11 --version
node --version
npm.cmd --version
$pg = Join-Path $env:ProgramFiles 'PostgreSQL\17\bin'
& "$pg\postgres.exe" --version
```

Stop on a failed command, unexpected files or version differences. Use the official reviewed revision from management for assessment. The default browser shell uses the four entries from one [React build](../frontend/README.md).

## 2. Prepare dependencies once

Follow the [vision environment instructions](../tests/vision/README.md) through installation of both pinned ONNX files and license notices. Use the exact OpenCV Zoo revision, size and SHA-256 in the [model manifest](TechStack.md#step-57-isolated-vision-baseline). The first acquisition needs access to approved sources or verified local copies. An LFS pointer is insufficient. Keep models and environments outside Git. Complete the same environment with the backend pins.

```powershell
$vision = Join-Path $env:LOCALAPPDATA 'FaceAccess\vision'
$python = Join-Path $vision 'cpython311-win64\Scripts\python.exe'
$env:FACEACCESS_VISION_MODELS = Join-Path $vision 'models\48b10fa505aeb51fbd127fc60a5c660040e823b7'
$env:PYTHONPATH = (Get-Location).Path
& $python -m pip install --only-binary=:all: -r backend/requirements.txt
& $python -m pip check
& $python -B tests/database/local_demo.py --check
npm.cmd ci --prefix frontend --ignore-scripts --no-audit --no-fund
npm.cmd run build --prefix frontend
```

For offline installation use a fresh Python 3.11.9 environment and a trusted folder containing all 30 wheel files in the [Windows lock](../tests/database/backend-wheels-win64.lock). Use this alternative to online pip installation. The npm cache must already include the platform packages selected by the lockfile. Keep the working directory at the repository root.

```powershell
$wheelDir = Read-Host 'Absolute path to the reviewed wheel directory'
$locked = Get-Content tests/database/backend-wheels-win64.lock | ForEach-Object {
    $name, $sha = $_ -split '\s+'
    $uri = [uri](Resolve-Path -LiteralPath (Join-Path $wheelDir $name)).Path
    "$($uri.AbsoluteUri) --hash=sha256:$sha"
}
$locked | & $python -m pip install --no-index --require-hashes -r -
& $python -m pip check
$env:npm_config_offline = 'true'
$env:npm_config_audit = 'false'
$env:npm_config_fund = 'false'
```

## 3. Rehearse and start

Use the [launcher](../Start-FaceAccessDemo.ps1) in the same shell. Leave FACEACCESS_TEST_PROFILE unset. Keep the default model and interpreter locations or supply the same verified paths explicitly.

```powershell
pwsh -NoProfile -File ./Start-FaceAccessDemo.ps1 -IsolatedSimulation -Smoke
if ($LASTEXITCODE) { throw 'Fix preflight or startup before continuing' }
pwsh -NoProfile -File ./Start-FaceAccessDemo.ps1 -IsolatedSimulation
```

The launcher checks PostgreSQL, Python packages and both model hashes, reinstalls the locked frontend and builds the assets. The [disposable harness](../tests/database/Invoke-TenantIdentityIntegration.ps1) initializes a private cluster, provisions role groups and test identities, installs extensions separately and applies the [34 migrations](../database/migrations/manifest.json) in order. Restricted workers and synthetic fixtures start before the browser origins are announced. Keep extensions, owners, migrator and service logins separate as documented in [database setup](../database/README.md). Never redirect this process to an existing database or change a recorded checksum. Profile 162 in the [verification record](../tests/database/README.md) checks the entire ledger against normalized UTF-8 source hashes, extension versions, forced RLS and grants.

Smoke should report four loopback URLs, protected administrator sign-in and cleanup. The second invocation starts fresh. Follow the [reviewer walkthrough](../README.md#reviewer-walkthrough) with the new private handoff and only those temporary Chromium pins. Expect Administrator, Subject, Notifications and Terminal. Verify the intended page at each URL. Keep credentials, pins, codes and session material private. The standalone health app cannot run this composition.

## 4. Stop, recover and relaunch

Press Enter in the launcher console. Wait for the disposable cluster and credential removal message. Confirm the old listeners are closed and the private handoff path no longer exists. Close the dedicated browser profile. Run the normal launch again to obtain new synthetic accounts and ports. Data from the previous run does not carry over.

| Symptom | Safe response | Verify |
|---|---|---|
| Dependency or model preflight fails | Correct the executable path or restore the exact verified artifact. A nonexistent Models path is a safe failure exercise. | Repeat the check and smoke before starting the UI |
| npm reports a cache miss | Refill from approved sources in a preparation environment. Preserve the lockfile. | Repeat offline install and build |
| Missing extension or checksum mismatch | Stop. Check the selected PostgreSQL distribution and reviewed checkout. Leave other clusters untouched. | Restart in a fresh disposable workspace |
| Port is occupied | Omit AdministratorPort for dynamic selection. Never terminate another service. | Check four distinct new listener URLs |
| Browser trust or stale session error | Close the stale profile. Use only the new handoff and fresh codes. Never bypass global TLS checks. | Reauthenticate on the matching origin |
| Abnormal shutdown | Keep residual files private. Identify the exact disposable directory and process owner before requesting targeted cleanup. | Confirm no orphan listeners or private handoff before retry |

Clean checkout testing uses a pre-provisioned host. Provisioning an empty Windows machine, external trust and production deployment remain unverified.

### Rehearsal scope

At `e8c4d0b` the test host already had the dedicated interpreter, model cache and prerequisite tools. The rehearsal additionally installed all locked wheel files with pip's offline hash checks into a temporary target directory, appended it to PYTHONPATH after the source root and ran the launcher in a clean detached checkout. It used the existing npm cache, then removed the temporary checkout. An administrator can prepare the offline wheel folder separately. Acquiring software on a blank machine and the alternate pip standard-input instructions above were not exercised.
