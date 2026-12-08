<#
.SYNOPSIS
  Makes the scanx pipeline a blocking build-validation policy on the default branch of
  every repository in an Azure DevOps project.

.DESCRIPTION
  For each repository (optionally filtered by -Repository), finds the pipeline to require
  (-PipelineId, or the pipeline named by -PipelineNamePattern with {repo} replaced by the
  repository name) and creates the build-validation policy on the repository's default
  branch, or updates the existing one for that pipeline.

  The personal access token is read from the AZDO_PAT environment variable only
  (scopes: Code (Read), Build (Read), Policy (Read & write)). Nothing is written to disk.
  Use -WhatIf to see what would change.

.EXAMPLE
  $env:AZDO_PAT = '<pat>'   # set in the session, never saved in a file
  ./apply-branch-policies.ps1 -Organization myorg -Project MyProject -WhatIf
  ./apply-branch-policies.ps1 -Organization myorg -Project MyProject -PipelineNamePattern '{repo}-scanx'
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [Parameter(Mandatory = $true)] [string] $Organization,
  [Parameter(Mandatory = $true)] [string] $Project,
  [int] $PipelineId = 0,
  [string] $PipelineNamePattern = '{repo}-scanx',
  [string] $Repository = '*',
  [string] $DisplayName = 'scanx',
  [int] $ValidDurationMinutes = 720
)

$ErrorActionPreference = 'Stop'
$BuildPolicyType = '0609b952-1397-4640-95ec-e00a01b2c241'   # "Build" (build validation) policy type
$ApiVersion = '7.1'

if (-not $env:AZDO_PAT) { throw 'Set the AZDO_PAT environment variable to a personal access token first.' }
$auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(':' + $env:AZDO_PAT))
$headers = @{ Authorization = "Basic $auth" }
$base = 'https://dev.azure.com/{0}/{1}/_apis' -f [Uri]::EscapeDataString($Organization), [Uri]::EscapeDataString($Project)

function Invoke-Azdo([string] $Method, [string] $Path, $Body = $null) {
  $sep = if ($Path.Contains('?')) { '&' } else { '?' }
  $uri = "$base/$Path$($sep)api-version=$ApiVersion"
  $params = @{ Method = $Method; Uri = $uri; Headers = $headers; ContentType = 'application/json' }
  if ($null -ne $Body) { $params.Body = ($Body | ConvertTo-Json -Depth 10) }
  Invoke-RestMethod @params
}

function Find-Pipeline([string] $RepoName) {
  if ($PipelineId -gt 0) { return $PipelineId }
  $name = $PipelineNamePattern.Replace('{repo}', $RepoName)
  $defs = Invoke-Azdo -Method Get -Path ("build/definitions?name=" + [Uri]::EscapeDataString($name))
  if ($defs.count -eq 0) { return 0 }
  return [int] $defs.value[0].id
}

$repos = (Invoke-Azdo -Method Get -Path 'git/repositories').value | Where-Object { $_.name -like $Repository }
foreach ($repo in $repos) {
  if (-not $repo.defaultBranch) { Write-Host "skip $($repo.name): no default branch (empty repository)"; continue }
  if ($repo.isDisabled) { Write-Host "skip $($repo.name): disabled"; continue }
  $pipeline = Find-Pipeline $repo.name
  if ($pipeline -eq 0) { Write-Warning "skip $($repo.name): no pipeline named '$($PipelineNamePattern.Replace('{repo}', $repo.name))'"; continue }

  $policy = @{
    isEnabled  = $true
    isBlocking = $true
    type       = @{ id = $BuildPolicyType }
    settings   = @{
      buildDefinitionId       = $pipeline
      displayName             = $DisplayName
      queueOnSourceUpdateOnly = $true
      manualQueueOnly         = $false
      validDuration           = $ValidDurationMinutes
      scope                   = @(@{ repositoryId = $repo.id; refName = $repo.defaultBranch; matchKind = 'exact' })
    }
  }
  $path = 'policy/configurations?repositoryId={0}&refName={1}&policyType={2}' -f $repo.id, [Uri]::EscapeDataString($repo.defaultBranch), $BuildPolicyType
  $existing = @((Invoke-Azdo -Method Get -Path $path).value | Where-Object { $_.settings.buildDefinitionId -eq $pipeline })
  $target = "$($repo.name) $($repo.defaultBranch) (pipeline $pipeline)"
  if ($existing.Count -gt 0) {
    if ($PSCmdlet.ShouldProcess($target, 'update the scanx build-validation policy')) {
      Invoke-Azdo -Method Put -Path "policy/configurations/$($existing[0].id)" -Body $policy | Out-Null
      Write-Host "updated $target"
    }
  } elseif ($PSCmdlet.ShouldProcess($target, 'create the scanx build-validation policy')) {
    Invoke-Azdo -Method Post -Path 'policy/configurations' -Body $policy | Out-Null
    Write-Host "created $target"
  }
}
