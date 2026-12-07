#requires -Version 5.1
<#
.SYNOPSIS
    CA-Optimizer.ps1
    Microsoft Entra Conditional Access(CA) 중복 분석 · 대상(사용자/그룹/디바이스)별 분석 · 최적 정책 제안 ·
    고객 데모 · 완전 정리(Cleanup)를 하나로 묶은 Menu Launcher 스크립트

.DESCRIPTION
    [핵심 기능]
      0. 로컬 PowerShell 사전 점검 (PS 5.1 / 7.x, 실행 정책, 언어 모드, TLS, .NET, Graph 모듈, 네트워크)
      1/2. Microsoft Graph 연결 (읽기 전용 = 분석용 최소 권한 / 쓰기 = 데모·배포·정리용)
      3. 현재 CA 정책 스냅샷 백업 (정책별 JSON + 전체 JSON + Named Location + 인증 강도)
      4. 전체 CA 중복/중첩 분석 → HTML
           - 완전 중복(EXACT) / 포함 관계(REDUNDANT, 중첩 그룹·전이적 멤버십 반영)
           - 제어 통합(GRANT_MERGE) / 대상 통합(SCOPE_MERGE) / 앱 통합(APP_MERGE)
           - 차단 정책에 가려진 정책(BLOCK_SHADOW) / 부분 중첩(OVERLAP)
           - 위생 점검: 긴급 계정 제외 누락, 삭제된 객체 참조, 비활성/Report-only 정책
           - "중복 설정된 CA 항목" 매트릭스 + Zero Trust 기준선 점검
      5. 특정 사용자/그룹/디바이스(UPN, 표시 이름, ObjectId, deviceId, CSV/TXT, 시뮬레이션 디바이스) 대상 분석 → HTML
           - 정책별 적용/제외/미적용 판정과 근거(직접 지정, 그룹·중첩 그룹, 역할, 게스트, 플랫폼, 디바이스 필터)
           - 해당 대상에 중복 적용되는 CA 항목과 불필요(포함 관계) 정책
      6. 1+2를 종합한 최적 CA 정책 제안 → HTML + JSON
           - 완전 중복 제거 → 포함 관계 제거 → 제어/대상/앱 병합을 수렴할 때까지 반복
           - 대상별 Before/After 교차 검증(보안 수준 유지 여부 자동 확인)
      7. 제안 정책을 Report-only로 배포 (선택, 실제 적용 없음)
      D. 고객 데모 (샘플 사용자/중첩 그룹/중복 CA 10개 생성 → 분석 → 최적안 도출, 원클릭 E2E)
      C. Cleanup (CA 정책 → 그룹 → 사용자 → 휴지통 영구 삭제 → 로컬 결과물 → 연결 해제 → 설치 모듈)
      S. 상태(State) 보기 + 결과 확인용 Entra 관리 센터 UI 경로

    [State 관리]
      %USERPROFILE%\CAOptimizer\state.json ($HOME/CAOptimizer/state.json)에
      단계별 완료 시각, 연결 테넌트, 생성한 모든 데모/제안 객체 ID, 리포트 경로를 기록합니다.
      → 스크립트를 다시 실행해도 이어서 진행 가능하며, Cleanup은 이 기록 + 이름 접두어 검색으로 이중 확인합니다.

.NOTES
    Version  : 1.0.4 (Zero Trust 기준선 범위 인식 판정 + 사용자×디바이스 결합 로그인 시뮬레이션)
    History  : 1.0.1 로그인 방식 선택 / 1.0.2 자체 디바이스 코드 로그인·토큰 자동 갱신 / 1.0.3 정밀 판정·검토 후보
               1.0.4 ① 기준선: '모든 사용자 + 사용(On)'일 때만 충족, 그 외 '부분 충족'(범위/Report-only 명시)
                     ② 메뉴 5: '사용자 | 디바이스' 결합 입력 (예: user01@contoso.com | simdevice:displayName=KIOSK-01...)
    모듈     : Microsoft.Graph.Authentication (v2.x) 만 사용 (Invoke-MgGraphRequest 기반, 모듈 충돌 최소화)
    권한     : 분석(읽기) = Policy.Read.All, Directory.Read.All, Application.Read.All
               쓰기(데모/배포/정리) = + Policy.ReadWrite.ConditionalAccess, User.ReadWrite.All, Group.ReadWrite.All
    Entra 역할: 분석 = Global Reader 또는 Security Reader
               데모 = Conditional Access Administrator + User Administrator + Groups Administrator (또는 Global Administrator)
    라이선스 : Microsoft Entra ID P1 이상
    호환     : Windows PowerShell 5.1 / PowerShell 7.x (Windows, macOS, Linux)
    인코딩   : 반드시 "UTF-8 with BOM"으로 저장된 상태를 유지하세요. (PS 5.1에서 한글 깨짐 방지)
    안전장치 : 데모/제안 정책은 항상 Report-only(enabledForReportingButNotEnforced)로만 생성 → 사용자 로그인에 영향 없음
               데모 사용자는 계정 사용 안 함(accountEnabled=false) 상태로 생성

.EXAMPLE
    PS> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    PS> .\CA-Optimizer.ps1
.EXAMPLE
    PS> .\CA-Optimizer.ps1 -WorkRoot D:\CAOPT -NoAutoOpen
#>
[CmdletBinding()]
param(
    # 상태 파일/리포트/스냅샷/로그가 저장되는 작업 폴더
    [string]$WorkRoot = (Join-Path -Path $HOME -ChildPath 'CAOptimizer'),
    # 스크립트가 만드는 모든 객체의 이름 접두어 (Cleanup 검색 키)
    [string]$Prefix = 'CAOPT',
    # HTML 리포트 자동 열기 비활성화
    [switch]$NoAutoOpen
)

#region ===== 0. 전역 설정 =====================================================================
$ErrorActionPreference = 'Stop'
$script:Version     = '1.0.4'
$script:StatePath   = Join-Path $WorkRoot 'state.json'
$script:ReportDir   = Join-Path $WorkRoot 'Reports'
$script:SnapshotDir = Join-Path $WorkRoot 'Snapshots'
$script:LogPath     = Join-Path $WorkRoot 'CAOptimizer.log'
$script:DemoPrefix  = "$Prefix-Demo"        # 데모 객체 접두어  (예: CAOPT-Demo-Sales)
$script:PropPrefix  = "$Prefix-Proposed"    # 제안 정책 접두어  (예: CAOPT-Proposed-P001 ...)
$script:IsWin       = ($PSVersionTable.PSEdition -eq 'Desktop') -or ($IsWindows -eq $true)
$script:TableSeq    = 0
$script:PropSeq     = 0
$script:Work        = $null

# 분석 중 재사용하는 메모리 캐시 (State와 달리 세션 한정)
$script:Cache = @{
    Policies    = $null   # CA 정책 원본
    Names       = @{}     # GUID → 표시 이름
    Transitive  = @{}     # "user|id" / "group|id" → 상위(전이적) 그룹 ID 목록
    LastTargets = $null   # 메뉴 5에서 분석한 대상 컨텍스트 (메뉴 6 교차 검증에 사용)
    Precise     = @{}     # [v1.0.3] "B|A" → 제외 범위 정밀 판정으로 포함 관계가 성립한 근거 문구
}
# [v1.0.3] 제외 범위 정밀 판정 사용 여부
#  - 기본 규칙(보수적): 포함하는 정책 B의 제외 대상이 A보다 넓으면 "포함 아님"
#  - 정밀 판정: A가 특정 사용자/그룹만 대상으로 할 때, A의 실제 적용 사용자(전이적 구성원 포함) 중
#    B의 추가 제외 대상(사용자/그룹/역할)에 해당하는 사람이 없으면 "포함"으로 판정
#  - 현재 멤버십/활성 역할 기준(PIM 적격 역할 미포함)이므로 리포트에 근거를 명시함
$script:PreciseExclusion = $true
$script:PreciseMaxUsers  = 500   # A의 실제 적용 사용자가 이보다 많으면 보수적 규칙 유지

# 최소 권한 원칙: 분석은 읽기 권한만, 데모/배포/정리 시에만 쓰기 권한
$script:ReadScopes  = @('Policy.Read.All', 'Directory.Read.All', 'Application.Read.All')
$script:WriteScopes = $script:ReadScopes + @('Policy.ReadWrite.ConditionalAccess', 'User.ReadWrite.All', 'Group.ReadWrite.All')

$script:StateRank = @{ 'enabled' = 3; 'enabledForReportingButNotEnforced' = 2; 'disabled' = 1 }

# 기본 제공 인증 강도 (Rank가 높을수록 허용 방법이 더 엄격 → 낮은 Rank 요구를 충족)
$script:BuiltInAuthStrength = @{
    '00000000-0000-0000-0000-000000000002' = @{ Name = 'Multifactor authentication'; Rank = 1 }
    '00000000-0000-0000-0000-000000000003' = @{ Name = 'Passwordless MFA';           Rank = 2 }
    '00000000-0000-0000-0000-000000000004' = @{ Name = 'Phishing-resistant MFA';     Rank = 3 }
}

# CA에서 GUID 대신 쓰이는 예약어
$script:WellKnown = @{
    'All' = 'All'; 'None' = 'None'; 'Office365' = 'Office 365'; 'MicrosoftAdminPortals' = 'Microsoft Admin Portals'
    'GuestsOrExternalUsers' = 'Guests/External users'; 'AllTrusted' = 'All trusted locations'
    '797f4846-ba00-4fd7-ba43-dac1f8f63013' = 'Windows Azure Service Management API'
}

$script:FindingLabel = @{
    'EXACT_DUPLICATE' = '완전 중복';            'REDUNDANT'      = '포함 관계(불필요 정책)'
    'GRANT_MERGE'     = '제어 통합 가능';        'SCOPE_MERGE'    = '대상(사용자) 통합 가능'
    'APP_MERGE'       = '리소스(앱) 통합 가능';  'BLOCK_SHADOW'   = '차단 정책에 가려짐'
    'OVERLAP'         = '부분 중첩(동일 제어)';  'NO_BREAKGLASS'  = '긴급 계정 제외 누락'
    'UNRESOLVED_REF'  = '삭제된 객체 참조';      'DISABLED'       = '비활성 정책'
    'REPORT_ONLY'     = 'Report-only 정책'
}
#endregion

#region ===== 1. 공통 유틸리티 =================================================================
function Initialize-WorkFolder {
    foreach ($d in @($WorkRoot, $script:ReportDir, $script:SnapshotDir)) {
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }
}

function Write-Log {
    param([string]$Message, [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'STEP')][string]$Level = 'INFO')
    $color = switch ($Level) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } 'STEP' { 'Cyan' } default { 'Gray' } }
    Write-Host ('[{0}] {1}' -f $Level, $Message) -ForegroundColor $color
    try {
        if (Test-Path -LiteralPath $WorkRoot) {
            Add-Content -LiteralPath $script:LogPath -Value ('{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message) -Encoding UTF8
        }
    } catch { }
}

function Write-Title([string]$Text) {
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
    Write-Host ('  ' + $Text) -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
}

function Write-Talk([string]$Text) {
    # 고객 데모 시 발표자가 읽을 "설명 포인트"
    Write-Host ('  ▶ 설명 포인트: ' + $Text) -ForegroundColor Magenta
}

function Wait-Key { [void](Read-Host '계속하려면 Enter') }

function Confirm-Action([string]$Message) {
    $a = Read-Host ($Message + "  → 진행하려면 대문자 YES 입력")
    return ($a -ceq 'YES')
}

function Test-IsGuid($Value) {
    return ([string]$Value -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
}

function ConvertTo-IsoDate($Value) {
    if (-not $Value) { return '' }
    try { return ([datetime]$Value).ToString('yyyy-MM-dd HH:mm') } catch { return [string]$Value }
}

# PSCustomObject(ConvertFrom-Json 결과) → [ordered] 해시테이블 (PS 5.1에는 -AsHashtable이 없으므로 직접 구현)
function ConvertTo-HashtableDeep {
    param($InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in @($InputObject.Keys)) { $h[$k] = ConvertTo-HashtableDeep $InputObject[$k] }
        return $h
    }
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $h = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-HashtableDeep $p.Value }
        return $h
    }
    if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [string]) {
        $list = @()
        foreach ($i in $InputObject) { $list += , (ConvertTo-HashtableDeep $i) }
        return , $list
    }
    return $InputObject
}

# null 값과 OData 메타데이터(@odata.context 등)를 재귀 제거 (@odata.type은 유지: externalTenants 등에서 필수)
function Remove-EmptyDeep {
    param($InputObject)
    if ($InputObject -is [System.Collections.IDictionary]) {
        $n = [ordered]@{}
        foreach ($k in @($InputObject.Keys)) {
            if ([string]$k -match '@odata\.(context|etag|nextLink|id)$') { continue }
            $v = $InputObject[$k]
            if ($null -eq $v) { continue }
            $n[$k] = Remove-EmptyDeep $v
        }
        return $n
    }
    if ($InputObject -is [array]) {
        $list = @()
        foreach ($i in $InputObject) { $list += , (Remove-EmptyDeep $i) }
        return , $list
    }
    return $InputObject
}

function ConvertTo-HtmlSafe($Text) {
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

function Open-File([string]$Path) {
    if ($NoAutoOpen) { return }
    try {
        if ($script:IsWin) { Invoke-Item -LiteralPath $Path }
        elseif ($IsMacOS) { & open $Path }
        else { & xdg-open $Path 2>$null }
    } catch { Write-Log "자동 열기 실패(직접 여세요): $Path" 'WARN' }
}

# 값 목록 정규화: null/빈 문자열 제거 + 문자열화 + 정렬 + 중복 제거 (호출 측은 항상 @( ) 로 감쌀 것)
function Get-Set {
    param($Value)
    $l = @()
    foreach ($v in @($Value)) { if ($null -ne $v -and "$v".Trim() -ne '') { $l += ([string]$v).Trim() } }
    $l | Sort-Object -Unique
}

function J($Values) { return (@($Values) -join ',') }

function Test-Subset {
    # $Small의 모든 원소가 $Big에 포함되는가 (빈 집합은 항상 True)
    param($Small, $Big)
    $bigArr = @($Big)
    foreach ($s in @($Small)) {
        if ($null -eq $s -or "$s" -eq '') { continue }
        if ($bigArr -notcontains $s) { return $false }
    }
    return $true
}
#endregion

#region ===== 2. State 관리 =====================================================================
function New-DefaultState {
    [ordered]@{
        Version     = $script:Version
        Created     = (Get-Date).ToString('s')
        Updated     = ''
        TenantId    = ''; TenantName = ''; Account = ''; ConnectMode = ''
        ModuleInstalledByScript = $false
        Steps       = [ordered]@{ Precheck = ''; Connect = ''; Snapshot = ''; Analysis = ''; Target = ''; Proposal = ''; Deploy = ''; DemoObjects = ''; DemoPolicies = ''; DemoRun = ''; Cleanup = '' }
        LastSnapshot     = ''
        LastAnalysisCsv  = ''
        LastProposalJson = ''
        Reports     = @()
        Demo        = [ordered]@{ Users = @(); Groups = @(); Policies = @() }
        Proposed    = @()
    }
}

function Import-State {
    $default = New-DefaultState
    if (Test-Path -LiteralPath $script:StatePath) {
        try {
            $raw = Get-Content -LiteralPath $script:StatePath -Raw -Encoding UTF8 | ConvertFrom-Json
            $loaded = ConvertTo-HashtableDeep $raw
            foreach ($k in @($default.Keys)) { if (-not $loaded.Contains($k)) { $loaded[$k] = $default[$k] } }
            foreach ($k in @($default.Steps.Keys)) { if (-not $loaded.Steps.Contains($k)) { $loaded.Steps[$k] = '' } }
            foreach ($k in @('Users', 'Groups', 'Policies')) {
                if (-not $loaded.Demo.Contains($k)) { $loaded.Demo[$k] = @() }
                $loaded.Demo[$k] = @(@($loaded.Demo[$k]) | Where-Object { $null -ne $_ })
            }
            $loaded['Reports']  = @(@($loaded.Reports)  | Where-Object { $null -ne $_ })
            $loaded['Proposed'] = @(@($loaded.Proposed) | Where-Object { $null -ne $_ })
            Write-Log "이전 State 로드: $($script:StatePath)" 'OK'
            return $loaded
        } catch {
            Write-Log "State 파일 로드 실패 → 새 State로 시작: $($_.Exception.Message)" 'WARN'
        }
    }
    return $default
}

function Save-State {
    if (-not (Test-Path -LiteralPath $WorkRoot)) { return }   # 로컬 정리 후에는 저장하지 않음
    $script:State['Updated'] = (Get-Date).ToString('s')
    $script:State | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $script:StatePath -Encoding UTF8
}

function Set-StepDone([string]$Step, [string]$Note = '') {
    $v = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    if ($Note) { $v = $v + ' | ' + $Note }
    $script:State.Steps[$Step] = $v
    Save-State
}

function Add-StateItem([string]$Area, [string]$Kind, $Item) {
    # $Area = 'Demo' (Kind = Users/Groups/Policies) 또는 'Proposed'
    if ($Area -eq 'Demo') {
        $exists = @($script:State.Demo[$Kind] | Where-Object { $_.Id -eq $Item.Id })
        if (-not $exists.Count) { $script:State.Demo[$Kind] = @($script:State.Demo[$Kind]) + , $Item }
    } else {
        $script:State['Proposed'] = @($script:State.Proposed) + , $Item
    }
    Save-State
}
#endregion

#region ===== 3. 로컬 PowerShell 사전 점검 =======================================================
function Invoke-Precheck {
    Write-Title '0. 로컬 PowerShell 사전 점검'
    $rows = New-Object System.Collections.Generic.List[object]
    function Add-Row([string]$Item, [string]$Result, [string]$Status, [string]$Hint = '') {
        $rows.Add([pscustomobject]@{ '항목' = $Item; '결과' = $Result; '상태' = $Status; '조치' = $Hint })
    }

    # (1) PowerShell 버전/에디션
    $v = $PSVersionTable.PSVersion
    $verOk = ($v.Major -eq 5 -and $v.Minor -ge 1) -or ($v.Major -ge 7)
    Add-Row 'PowerShell 버전' ("{0} ({1})" -f $v, $PSVersionTable.PSEdition) $(if ($verOk) { 'OK' } else { 'FAIL' }) $(if ($verOk) { '' } else { 'PS 5.1 또는 7.x 사용' })
    Add-Row 'OS / 프로세스' ("{0} / 64bit={1}" -f [Environment]::OSVersion.VersionString, [Environment]::Is64BitProcess) 'OK'
    if ($Host.Name -match 'ISE') { Add-Row '호스트' $Host.Name 'WARN' '콘솔/Windows Terminal 권장 (ISE에서는 로그인 방식 3=디바이스 코드 사용)' } else { Add-Row '호스트' $Host.Name 'OK' }

    # (2) .NET Framework (PS 5.1 전용: Graph SDK v2는 4.7.2 이상 필요)
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        try {
            $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release).Release
            Add-Row '.NET Framework' "Release $rel" $(if ($rel -ge 461808) { 'OK' } else { 'FAIL' }) $(if ($rel -ge 461808) { '' } else { '.NET Framework 4.7.2 이상 설치' })
        } catch { Add-Row '.NET Framework' '확인 불가' 'WARN' }
    }

    # (3) 실행 정책 / 언어 모드
    if ($script:IsWin) {
        $ep = Get-ExecutionPolicy
        $epOk = $ep -in @('RemoteSigned', 'Unrestricted', 'Bypass')
        Add-Row '실행 정책(Effective)' "$ep" $(if ($epOk) { 'OK' } else { 'WARN' }) $(if ($epOk) { '' } else { 'Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass' })
    }
    $lm = $ExecutionContext.SessionState.LanguageMode
    Add-Row '언어 모드' "$lm" $(if ($lm -eq 'FullLanguage') { 'OK' } else { 'FAIL' }) $(if ($lm -eq 'FullLanguage') { '' } else { 'Constrained Language Mode(AppLocker/WDAC) 예외 필요' })

    # (4) TLS 1.2 (PS 5.1)
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Add-Row 'TLS 1.2' '현재 세션에 활성화' 'OK'
    }

    # (5) Microsoft.Graph.Authentication 모듈
    $mods = @(Get-Module -ListAvailable -Name Microsoft.Graph.Authentication | Sort-Object Version -Descending)
    if ($mods.Count -eq 0) {
        Add-Row 'Microsoft.Graph.Authentication' '미설치' 'FAIL' '아래 질문에서 Y → CurrentUser 범위 설치'
    } else {
        $top = $mods[0]
        Add-Row 'Microsoft.Graph.Authentication' ("v{0} ({1})" -f $top.Version, $top.ModuleBase) $(if ($top.Version.Major -ge 2) { 'OK' } else { 'WARN' }) $(if ($top.Version.Major -ge 2) { '' } else { 'Update-Module Microsoft.Graph.Authentication (v2 권장)' })
        if ($mods.Count -gt 1) { Add-Row 'Graph 모듈 다중 버전' ("{0}개 버전 설치됨" -f $mods.Count) 'WARN' '어셈블리 충돌 시 새 세션에서 실행' }
    }
    $loadedAz = @(Get-Module -Name Az.Accounts)
    if ($loadedAz.Count) { Add-Row 'Az.Accounts 로드됨' 'MSAL 버전 충돌 가능' 'WARN' '새 PowerShell 세션에서 실행 권장' }

    # (6) 네트워크
    foreach ($hn in @('graph.microsoft.com', 'login.microsoftonline.com')) {
        try { [void][System.Net.Dns]::GetHostAddresses($hn); Add-Row "DNS: $hn" '해석 성공' 'OK' }
        catch { Add-Row "DNS: $hn" '해석 실패' 'FAIL' '네트워크/DNS/프록시 확인' }
    }
    try {
        $resp = Invoke-WebRequest -Uri 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration' -UseBasicParsing -TimeoutSec 15
        Add-Row 'HTTPS(Entra 로그인 엔드포인트)' ("HTTP {0}" -f $resp.StatusCode) 'OK'
    } catch {
        Add-Row 'HTTPS(Entra 로그인 엔드포인트)' $_.Exception.Message 'WARN' '프록시: [System.Net.WebRequest]::DefaultWebProxy.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials'
    }

    # (7) 작업 폴더 쓰기
    try {
        Initialize-WorkFolder
        $tf = Join-Path $WorkRoot '.write_test'
        Set-Content -LiteralPath $tf -Value 'ok'; Remove-Item -LiteralPath $tf -Force
        Add-Row '작업 폴더 쓰기' $WorkRoot 'OK'
    } catch { Add-Row '작업 폴더 쓰기' $WorkRoot 'FAIL' '-WorkRoot 로 쓰기 가능한 경로 지정' }

    $rows | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host

    # 모듈 설치 제안
    if ($mods.Count -eq 0) {
        $ans = Read-Host 'Microsoft.Graph.Authentication 모듈을 CurrentUser 범위로 설치할까요? (Y/n)'
        if ($ans -notmatch '^(n|no)$') {
            try {
                if ($PSVersionTable.PSEdition -eq 'Desktop') {
                    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                    if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
                        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
                    }
                }
                Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber -Repository PSGallery
                $script:State['ModuleInstalledByScript'] = $true   # 전체 Cleanup 시 제거 대상으로 기록
                Save-State
                Write-Log 'Microsoft.Graph.Authentication 설치 완료' 'OK'
            } catch { Write-Log "모듈 설치 실패: $($_.Exception.Message)" 'ERROR' }
        }
    }

    $fail = @($rows | Where-Object { $_.'상태' -eq 'FAIL' }).Count
    $warn = @($rows | Where-Object { $_.'상태' -eq 'WARN' }).Count
    if ($fail -eq 0) { Write-Log ("사전 점검 통과 (경고 {0}건)" -f $warn) 'OK' } else { Write-Log ("사전 점검 실패 {0}건 / 경고 {1}건 → 조치 후 재실행" -f $fail, $warn) 'ERROR' }
    Set-StepDone 'Precheck' ("FAIL={0}, WARN={1}" -f $fail, $warn)
}
#endregion

#region ===== 4. Microsoft Graph 연결/호출 =======================================================
function Get-HttpStatus($ErrorRecord) {
    try {
        if ($ErrorRecord.Exception.Response -and $ErrorRecord.Exception.Response.StatusCode) { return [int]$ErrorRecord.Exception.Response.StatusCode }
    } catch { }
    $m = [string]$ErrorRecord.Exception.Message
    if ($m -match 'TooManyRequests')       { return 429 }
    if ($m -match 'NotFound')              { return 404 }
    if ($m -match 'BadRequest')            { return 400 }
    if ($m -match 'Forbidden')             { return 403 }
    if ($m -match 'Unauthorized')          { return 401 }
    if ($m -match 'ServiceUnavailable')    { return 503 }
    if ($m -match 'InternalServerError')   { return 500 }
    if ($m -match 'GatewayTimeout')        { return 504 }
    if ($m -match 'BadGateway')            { return 502 }
    if ($m -match '\b([1-5]\d\d)\b')       { return [int]$Matches[1] }
    return 0
}

# 모든 Graph 호출의 단일 진입점: 페이징(-All), 429/5xx 지수 백오프, 신규 객체 복제 지연(-RetryBadRequest) 처리
function Invoke-CAGraph {
    param(
        [ValidateSet('GET', 'POST', 'PATCH', 'DELETE')][string]$Method = 'GET',
        [Parameter(Mandatory = $true)][string]$Uri,
        $Body = $null,
        [switch]$All,
        [switch]$RetryBadRequest,
        [int]$MaxRetry = 5
    )
    if ($Uri -notmatch '^https://') { $Uri = 'https://graph.microsoft.com/' + $Uri.TrimStart('/') }
    $results = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    [void](Update-CAToken)   # 자체 토큰 연결 시 만료 임박하면 자동 갱신
    $refreshed = $false
    do {
        $attempt = 0
        while ($true) {
            try {
                $params = @{ Method = $Method; Uri = $next; OutputType = 'PSObject'; ErrorAction = 'Stop' }
                if ($null -ne $Body) {
                    if ($Body -is [string]) { $params['Body'] = $Body } else { $params['Body'] = ($Body | ConvertTo-Json -Depth 30 -Compress) }
                    $params['ContentType'] = 'application/json'
                }
                $resp = Invoke-MgGraphRequest @params
                break
            } catch {
                $attempt++
                $status = Get-HttpStatus $_
                if ($status -eq 401 -and -not $refreshed -and $script:Auth -and $script:Auth.Custom) {
                    $refreshed = $true
                    if (Update-CAToken -Force) { $attempt--; continue }
                }
                $retryable = ($status -in @(429, 500, 502, 503, 504)) -or ($RetryBadRequest -and $status -in @(400, 404))
                if ($retryable -and $attempt -le $MaxRetry) {
                    $wait = [int][Math]::Min(60, [Math]::Pow(2, $attempt) * 2)
                    Write-Log ("Graph {0} 재시도 {1}/{2} (HTTP {3}) → {4}초 대기" -f $Method, $attempt, $MaxRetry, $status, $wait) 'WARN'
                    Start-Sleep -Seconds $wait
                    continue
                }
                throw
            }
        }
        if ($All -and $null -ne $resp -and $resp.PSObject.Properties['value']) {
            foreach ($item in @($resp.value)) { if ($null -ne $item) { $results.Add($item) } }
            $next = $resp.'@odata.nextLink'
        } else {
            return $resp
        }
    } while ($next)
    return $results.ToArray()
}

#----------------------------------------------------------------------------------------------
# [v1.0.2] 자체 디바이스 코드 로그인 (호스트 독립)
#  - Graph SDK의 -UseDeviceCode는 코드를 Console.WriteLine으로 출력 → PowerShell ISE 등에서는
#    코드가 화면에 표시되지 않음. 이를 피하기 위해 OAuth2 디바이스 코드 흐름을 직접 구현하고
#    Write-Host로 코드를 표시한 뒤, 받은 액세스 토큰으로 Connect-MgGraph -AccessToken 연결.
#  - 클라이언트: Microsoft Graph Command Line Tools (Connect-MgGraph 기본 앱과 동일, 공용 클라이언트)
#  - 리프레시 토큰은 메모리($script:Auth)에만 보관 → 파일/State에 저장하지 않음. 만료 5분 전 자동 갱신.
#----------------------------------------------------------------------------------------------
$script:GraphCliAppId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
$script:Auth = $null

function ConvertFrom-CAJwt {
    # JWT 페이로드 디코드 (tid, upn, scp 확인용) - 서명 검증 없음(표시/판단 용도)
    param([string]$Token)
    try {
        $part = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
        switch ($part.Length % 4) { 2 { $part += '==' } 3 { $part += '=' } }
        return ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($part)) | ConvertFrom-Json)
    } catch { return $null }
}

function Get-CAErrorBody {
    # Invoke-RestMethod 오류 응답 본문(JSON) 추출 - PS 5.1/7 공통
    param($ErrorRecord)
    $txt = $null
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $txt = $ErrorRecord.ErrorDetails.Message }
    elseif ($ErrorRecord.Exception.Response -and ($ErrorRecord.Exception.Response | Get-Member -Name GetResponseStream -ErrorAction SilentlyContinue)) {
        try { $sr = New-Object IO.StreamReader($ErrorRecord.Exception.Response.GetResponseStream()); $txt = $sr.ReadToEnd(); $sr.Close() } catch { }
    }
    if ($txt) { try { return ($txt | ConvertFrom-Json) } catch { } }
    return $null
}

function Connect-CAMgWithToken {
    # 액세스 토큰으로 Graph SDK 세션 연결 (v1: string, v2: SecureString 자동 판별)
    param([string]$AccessToken)
    $cmd = Get-Command Connect-MgGraph
    $tok = $AccessToken
    if ($cmd.Parameters['AccessToken'].ParameterType -eq [System.Security.SecureString]) {
        $tok = ConvertTo-SecureString -String $AccessToken -AsPlainText -Force
    }
    $p = @{ AccessToken = $tok; ErrorAction = 'Stop' }
    if ($cmd.Parameters.ContainsKey('NoWelcome')) { $p['NoWelcome'] = $true }
    Connect-MgGraph @p | Out-Null
}

function Set-CAAuthFromTokenResponse {
    param($Resp, [string]$Tenant)
    $claims = ConvertFrom-CAJwt $Resp.access_token
    $scp = @()
    if ($claims -and $claims.scp) { $scp = @(([string]$claims.scp).Split(' ') | Where-Object { $_ }) }
    elseif ($Resp.scope) { $scp = @(([string]$Resp.scope).Split(' ') | ForEach-Object { $_ -replace '^https://graph\.microsoft\.com/', '' } | Where-Object { $_ }) }
    $acct = $null
    if ($claims) { foreach ($n in @('upn', 'preferred_username', 'unique_name')) { if ($claims.$n) { $acct = [string]$claims.$n; break } } }
    $script:Auth = @{
        Custom       = $true
        Tenant       = $Tenant
        RefreshToken = $Resp.refresh_token
        ExpiresAt    = (Get-Date).AddSeconds([int]$Resp.expires_in)
        Scopes       = $scp
        Account      = $acct
        TenantId     = $(if ($claims) { [string]$claims.tid } else { $null })
        RequestScope = $script:Auth_RequestScope
    }
}

function Connect-CADeviceCode {
    param([string[]]$Scopes, [string]$Tenant)
    if (-not $Tenant) { $Tenant = 'organizations' }
    $scopeStr = (@($Scopes | ForEach-Object { 'https://graph.microsoft.com/' + $_ }) + @('offline_access', 'openid', 'profile')) -join ' '
    $script:Auth_RequestScope = $scopeStr
    $base = "https://login.microsoftonline.com/$Tenant/oauth2/v2.0"
    $dc = Invoke-RestMethod -Method Post -Uri "$base/devicecode" -ContentType 'application/x-www-form-urlencoded' `
        -Body @{ client_id = $script:GraphCliAppId; scope = $scopeStr } -ErrorAction Stop

    Write-Host ''
    Write-Host ('  ' + ('*' * 60)) -ForegroundColor Yellow
    Write-Host ('   1) 브라우저 주소 : {0}' -f $dc.verification_uri) -ForegroundColor Yellow
    Write-Host ('   2) 입력할 코드   : {0}' -f $dc.user_code) -ForegroundColor Black -BackgroundColor Yellow
    Write-Host ('   3) 제한 시간     : {0}분 (관리자 계정은 InPrivate 창 권장)' -f [int]($dc.expires_in / 60)) -ForegroundColor Yellow
    Write-Host ('  ' + ('*' * 60)) -ForegroundColor Yellow
    try { Set-Clipboard -Value $dc.user_code -ErrorAction Stop; Write-Host '   → 코드가 클립보드에 복사되었습니다 (Ctrl+V).' -ForegroundColor DarkGray } catch { }
    $open = Read-Host '   InPrivate(Edge) 창으로 로그인 페이지를 바로 열까요? (Y/n)'
    if ($open -notmatch '^(n|no)$') {
        try { Start-Process 'msedge.exe' -ArgumentList '-inprivate', $dc.verification_uri -ErrorAction Stop }
        catch { try { Start-Process $dc.verification_uri } catch { Write-Log '브라우저를 열 수 없습니다. 주소를 직접 입력하세요.' 'WARN' } }
    }
    Write-Host '   로그인 완료를 기다리는 중... (취소: Ctrl+C)' -ForegroundColor DarkGray

    $interval = [int]$dc.interval; if ($interval -lt 1) { $interval = 5 }
    $deadline = (Get-Date).AddSeconds([int]$dc.expires_in)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $interval
        try {
            $tok = Invoke-RestMethod -Method Post -Uri "$base/token" -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop `
                -Body @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $script:GraphCliAppId; device_code = $dc.device_code }
            Set-CAAuthFromTokenResponse -Resp $tok -Tenant $Tenant
            Connect-CAMgWithToken -AccessToken $tok.access_token
            Write-Host ''
            return
        } catch {
            $eb = Get-CAErrorBody $_
            $code = if ($eb) { [string]$eb.error } else { '' }
            if ($code -eq 'authorization_pending') { Write-Host '.' -NoNewline -ForegroundColor DarkGray; continue }
            if ($code -eq 'slow_down') { $interval += 5; continue }
            $desc = if ($eb -and $eb.error_description) { ([string]$eb.error_description).Split("`n")[0] } else { $_.Exception.Message }
            throw ("디바이스 코드 로그인 실패 [{0}] {1}" -f $code, $desc)
        }
    }
    throw '디바이스 코드 제한 시간이 지났습니다. 다시 시도하세요.'
}

function Update-CAToken {
    # 자체 디바이스 코드로 연결된 경우에만: 만료 5분 전(또는 -Force) 리프레시 토큰으로 갱신
    param([switch]$Force)
    if (-not $script:Auth -or -not $script:Auth.Custom -or -not $script:Auth.RefreshToken) { return $false }
    if (-not $Force -and (Get-Date) -lt $script:Auth.ExpiresAt.AddMinutes(-5)) { return $false }
    try {
        $tenant = $script:Auth.Tenant
        if ($script:Auth.TenantId) { $tenant = $script:Auth.TenantId }
        $tok = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$tenant/oauth2/v2.0/token" -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop `
            -Body @{ grant_type = 'refresh_token'; client_id = $script:GraphCliAppId; refresh_token = $script:Auth.RefreshToken; scope = $script:Auth.RequestScope }
        $script:Auth_RequestScope = $script:Auth.RequestScope
        Set-CAAuthFromTokenResponse -Resp $tok -Tenant $script:Auth.Tenant
        Connect-CAMgWithToken -AccessToken $tok.access_token
        Write-Log '액세스 토큰 자동 갱신 완료' 'INFO'
        return $true
    } catch {
        Write-Log ('토큰 갱신 실패 → 메뉴 1/2로 다시 로그인하세요: ' + $_.Exception.Message) 'WARN'
        return $false
    }
}

function Get-CAConnInfo {
    # 연결 정보(계정/테넌트/권한): SDK 컨텍스트 우선, 토큰 연결이면 JWT 클레임으로 보완
    $ctx = $null; try { $ctx = Get-MgContext } catch { }
    if (-not $ctx) { return $null }
    $acct = $ctx.Account; $tid = $ctx.TenantId; $scp = @($ctx.Scopes | Where-Object { $_ })
    if ($script:Auth -and $script:Auth.Custom) {
        if (-not $acct) { $acct = $script:Auth.Account }
        if (-not $tid) { $tid = $script:Auth.TenantId }
        if ($scp.Count -eq 0) { $scp = @($script:Auth.Scopes) }
    }
    return [pscustomobject]@{ Account = $acct; TenantId = $tid; Scopes = $scp }
}

function Connect-CAGraph {
    param([ValidateSet('Read', 'Write')][string]$Mode = 'Read')
    Write-Title ("Microsoft Graph 연결 ({0})" -f $(if ($Mode -eq 'Write') { '쓰기: 데모/배포/정리' } else { '읽기 전용: 분석' }))
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    $scopes = if ($Mode -eq 'Write') { $script:WriteScopes } else { $script:ReadScopes }
    Write-Host ('요청 권한: ' + ($scopes -join ', ')) -ForegroundColor DarkGray
    $tenant = Read-Host '테넌트 ID 또는 도메인 (Enter = 로그인 계정의 홈 테넌트)'
    if ($tenant) { $tenant = $tenant.Trim() }
    # ---------------------------------------------------------------------------------------
    # 로그인 방식
    #  1 = 기본(WAM)        : Windows 계정 선택 창
    #  2 = 브라우저(WAM 끔) : 기본 브라우저 로그인 → localhost 수신기로 토큰 수신
    #  3 = 디바이스 코드    : 스크립트가 직접 코드를 표시(모든 호스트 지원, ISE 포함) ← 권장
    # PowerShell ISE에서는 1/2가 구형 내장 브라우저("Unsupported browser")로 열려 실패하므로 3이 기본값.
    # ---------------------------------------------------------------------------------------
    $isIse = ($Host.Name -match 'ISE')
    $def = '1'
    if ($isIse) {
        $def = '3'
        Write-Host '[알림] PowerShell ISE에서 실행 중입니다. ISE에서는 방식 1/2가 지원되지 않는 내장 브라우저로 열립니다 → 방식 3 권장' -ForegroundColor Yellow
    }
    Write-Host '로그인 방식: 1=기본(WAM 계정 선택 창)  2=브라우저(WAM 끔)  3=디바이스 코드(권장: ISE/다른 테넌트/관리자 계정)' -ForegroundColor DarkGray
    $method = Read-Host ("선택 (Enter = {0})" -f $def)
    if ($method -notmatch '^[123]$') { $method = $def }

    try { if (Get-MgContext) { Disconnect-MgGraph | Out-Null } } catch { }
    $script:Auth = $null

    $connected = $false
    try {
        while (-not $connected) {
            try {
                if ($method -eq '3') {
                    Connect-CADeviceCode -Scopes $scopes -Tenant $tenant
                } else {
                    $p = @{ Scopes = $scopes; ErrorAction = 'Stop' }
                    if ($tenant) { $p['TenantId'] = $tenant }
                    if ((Get-Command Connect-MgGraph).Parameters.ContainsKey('NoWelcome')) { $p['NoWelcome'] = $true }
                    if ((Get-Command Connect-MgGraph).Parameters.ContainsKey('ContextScope')) { $p['ContextScope'] = 'Process' }
                    $optCmd = Get-Command Set-MgGraphOption -ErrorAction SilentlyContinue
                    if ($optCmd -and $optCmd.Parameters.ContainsKey('DisableLoginByWAM')) {
                        try { Set-MgGraphOption -DisableLoginByWAM ($method -eq '2') | Out-Null } catch { }
                    }
                    Connect-MgGraph @p | Out-Null
                }
                $connected = $true
            }
            catch {
                $msg = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
                Write-Log ("로그인 실패(방식 {0}): {1}" -f $method, $msg) 'ERROR'
                if ($msg -match 'AADSTS50199|AADSTS53003|blocked') { Write-Log '조건부 액세스(인증 흐름 제한 등)로 차단되었을 수 있습니다. 다른 방식을 시도하세요.' 'WARN' }
                $next = if ($method -eq '3') { '2' } elseif ($method -eq '1') { $(if ($isIse) { '3' } else { '2' }) } else { '3' }
                $ans = Read-Host ("다른 방식으로 재시도할까요? 1=WAM 2=브라우저 3=디바이스 코드 N=취소 (Enter = {0})" -f $next)
                if ($ans -match '^(n|no)$') { throw }
                if ($ans -match '^[123]$') { $method = $ans } else { $method = $next }
            }
        }
    }
    finally {
        # Set-MgGraphOption 값은 사용자 프로필에 저장되므로 기본값(WAM 사용)으로 원복
        $optCmd = Get-Command Set-MgGraphOption -ErrorAction SilentlyContinue
        if ($optCmd -and $optCmd.Parameters.ContainsKey('DisableLoginByWAM')) { try { Set-MgGraphOption -DisableLoginByWAM $false | Out-Null } catch { } }
    }

    $ci = Get-CAConnInfo
    $org = @((Invoke-CAGraph -Uri 'v1.0/organization?$select=id,displayName').value)[0]
    $tid = $ci.TenantId; if (-not $tid -and $org) { $tid = $org.id }
    if ($script:State.TenantId -and $script:State.TenantId -ne $tid) {
        Write-Log ("주의: State에 기록된 테넌트({0})와 다른 테넌트에 연결되었습니다. 이전 데모 객체 Cleanup은 원래 테넌트에서 수행하세요." -f $script:State.TenantId) 'WARN'
    }
    $script:State['TenantId'] = $tid
    $script:State['TenantName'] = $org.displayName
    $script:State['Account'] = $ci.Account
    $script:State['ConnectMode'] = $Mode
    # 테넌트/권한이 바뀌면 캐시 초기화
    $script:Cache.Policies = $null; $script:Cache.Names = @{}; $script:Cache.Transitive = @{}
    $missing = @($scopes | Where-Object { @($ci.Scopes) -notcontains $_ })
    if ($missing.Count) { Write-Log ('동의되지 않은 권한: ' + ($missing -join ', ') + ' → 관리자 동의 필요') 'WARN' }
    Write-Log ("연결 완료: {0} / {1} ({2})" -f $ci.Account, $org.displayName, $tid) 'OK'
    Set-StepDone 'Connect' ("{0} | {1}" -f $Mode, $ci.Account)
}

function Assert-Connected {
    param([switch]$NeedWrite)
    if (-not (Get-Command Get-MgContext -ErrorAction SilentlyContinue)) {
        throw 'Microsoft.Graph.Authentication 모듈이 없습니다. 메뉴 0(사전 점검)에서 설치하세요.'
    }
    $ctx = Get-MgContext
    if (-not $ctx) {
        Write-Log 'Graph 미연결 → 연결을 진행합니다.' 'WARN'
        Connect-CAGraph -Mode $(if ($NeedWrite) { 'Write' } else { 'Read' })
        return
    }
    if ($NeedWrite) {
        $ci = Get-CAConnInfo
        $missing = @($script:WriteScopes | Where-Object { @($ci.Scopes) -notcontains $_ })
        if ($missing.Count) {
            Write-Log ('쓰기 권한 부족(' + ($missing -join ', ') + ') → 쓰기 모드로 재연결') 'WARN'
            Connect-CAGraph -Mode Write
        }
    }
}
#endregion

#region ===== 5. 데이터 수집 / 이름 해석 =========================================================
function Get-CAPolicies {
    param([switch]$Refresh)
    if ($Refresh -or $null -eq $script:Cache.Policies) {
        $script:Cache.Policies = @(Invoke-CAGraph -Uri 'v1.0/identity/conditionalAccess/policies' -All)
        Write-Log ("CA 정책 {0}개 조회" -f $script:Cache.Policies.Count) 'OK'
    }
    return $script:Cache.Policies
}

# 분석 대상 정책 선택: 이름 접두어 필터 + (이전에 배포한 제안 정책은 기본 제외)
function Get-CAPolicySet {
    param([string]$NameFilter = '', [switch]$IncludeProposed)
    $pols = @(Get-CAPolicies -Refresh)
    if (-not $IncludeProposed) { $pols = @($pols | Where-Object { $_.displayName -notlike "$($script:PropPrefix)-*" }) }
    if ($NameFilter) { $pols = @($pols | Where-Object { $_.displayName -like "$NameFilter*" }) }
    return $pols
}

function Resolve-CANames {
    param([object[]]$Policies)
    Write-Log '정책에 참조된 사용자/그룹/역할/앱/위치 이름 해석 중...' 'INFO'
    $dirIds = New-Object 'System.Collections.Generic.HashSet[string]'
    $appIds = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($p in $Policies) {
        $u = $p.conditions.users
        foreach ($i in (@($u.includeUsers) + @($u.excludeUsers) + @($u.includeGroups) + @($u.excludeGroups))) { if (Test-IsGuid $i) { [void]$dirIds.Add([string]$i) } }
        foreach ($i in (@($p.conditions.applications.includeApplications) + @($p.conditions.applications.excludeApplications))) { if ((Test-IsGuid $i) -and -not $script:WellKnown.ContainsKey([string]$i)) { [void]$appIds.Add([string]$i) } }
    }
    # 사용자/그룹: getByIds (1회 최대 1000개)
    $ids = @($dirIds | Where-Object { -not $script:Cache.Names.ContainsKey($_) })
    for ($i = 0; $i -lt $ids.Count; $i += 1000) {
        $chunk = @($ids[$i..([Math]::Min($i + 999, $ids.Count - 1))])
        try {
            $r = Invoke-CAGraph -Method POST -Uri 'v1.0/directoryObjects/getByIds' -Body @{ ids = $chunk; types = @('user', 'group') }
            foreach ($o in @($r.value)) {
                if ($o.'@odata.type' -eq '#microsoft.graph.user') { $script:Cache.Names[$o.id] = ('{0} ({1})' -f $o.displayName, $o.userPrincipalName) }
                else { $script:Cache.Names[$o.id] = [string]$o.displayName }
            }
        } catch { Write-Log "사용자/그룹 이름 해석 실패: $($_.Exception.Message)" 'WARN' }
    }
    # 역할: 템플릿 ID 기준 (기본 제공 + 사용자 지정)
    try {
        foreach ($rt in @(Invoke-CAGraph -Uri 'v1.0/directoryRoleTemplates' -All)) { $script:Cache.Names[$rt.id] = [string]$rt.displayName }
        foreach ($rd in @(Invoke-CAGraph -Uri 'v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -All)) {
            $script:Cache.Names[$rd.id] = [string]$rd.displayName
            if ($rd.templateId) { $script:Cache.Names[$rd.templateId] = [string]$rd.displayName }
        }
    } catch { Write-Log "역할 이름 해석 실패: $($_.Exception.Message)" 'WARN' }
    # 앱(서비스 주체)
    foreach ($aid in @($appIds)) {
        if ($script:Cache.Names.ContainsKey($aid)) { continue }
        try {
            $r = Invoke-CAGraph -Uri ('v1.0/servicePrincipals?$filter=appId eq ''{0}''&$select=appId,displayName' -f $aid)
            $sp = @($r.value) | Select-Object -First 1
            if ($sp) { $script:Cache.Names[$aid] = [string]$sp.displayName }
        } catch { }
    }
    # Named Location / 인증 강도
    try { foreach ($nl in @(Invoke-CAGraph -Uri 'v1.0/identity/conditionalAccess/namedLocations' -All)) { $script:Cache.Names[$nl.id] = [string]$nl.displayName } } catch { }
    try { foreach ($as in @(Invoke-CAGraph -Uri 'v1.0/policies/authenticationStrengthPolicies' -All)) { $script:Cache.Names[$as.id] = [string]$as.displayName } } catch { }
}

function Get-Name([string]$Id) {
    if (-not $Id) { return '' }
    if ($script:WellKnown.ContainsKey($Id)) { return $script:WellKnown[$Id] }
    if ($script:Cache.Names.ContainsKey($Id)) { return $script:Cache.Names[$Id] }
    if (Test-IsGuid $Id) { return "$Id (미해결)" }
    return $Id
}

# 사용자/그룹의 상위(전이적) 그룹 ID — 중첩 그룹을 통한 간접 포함 판정에 사용 (캐시)
function Get-TransitiveGroupIds {
    param([string]$Id, [ValidateSet('user', 'group')][string]$Kind)
    $key = "$Kind|$Id"
    if ($script:Cache.Transitive.ContainsKey($key)) { return @($script:Cache.Transitive[$key]) }
    $gids = @(); $rids = @()
    try {
        $seg = if ($Kind -eq 'user') { 'users' } else { 'groups' }
        $items = @(Invoke-CAGraph -Uri ('v1.0/{0}/{1}/transitiveMemberOf?$top=999' -f $seg, $Id) -All)
        foreach ($it in $items) {
            if ($it.'@odata.type' -eq '#microsoft.graph.group') {
                $gids += [string]$it.id
                if (-not $script:Cache.Names.ContainsKey($it.id)) { $script:Cache.Names[$it.id] = [string]$it.displayName }
            }
            elseif ($it.'@odata.type' -eq '#microsoft.graph.directoryRole' -and $it.roleTemplateId) { $rids += [string]$it.roleTemplateId }
        }
    } catch { }
    if ($Kind -eq 'user') { $script:Cache.Transitive["role|$Id"] = $rids }
    $script:Cache.Transitive[$key] = $gids
    return $gids
}

# [v1.0.3] 사용자의 활성 디렉터리 역할(roleTemplateId) - CA의 includeRoles/excludeRoles와 같은 ID 체계
function Get-UserRoleTemplateIds([string]$Id) {
    if (-not $script:Cache.Transitive.ContainsKey("role|$Id")) {
        [void]$script:Cache.Transitive.Remove("user|$Id")   # 그룹만 캐시된 경우 역할까지 함께 다시 조회
        [void](Get-TransitiveGroupIds -Id $Id -Kind user)
    }
    return @($script:Cache.Transitive["role|$Id"])
}

# [v1.0.3] 그룹의 전이적 사용자 구성원 ID (중첩 그룹 포함)
function Get-GroupUserIds([string]$Id) {
    $key = "members|$Id"
    if ($script:Cache.Transitive.ContainsKey($key)) { $c = $script:Cache.Transitive[$key]; if ($null -eq $c) { return $null }; return ,([string[]]$c) }
    $ids = $null
    try { $ids = @(Invoke-CAGraph -Uri ('v1.0/groups/{0}/transitiveMembers/microsoft.graph.user?$select=id&$top=999' -f $Id) -All | ForEach-Object { [string]$_.id }) }
    catch { $ids = $null }   # 조회 실패 → $null (호출 측에서 보수적 판정)
    if ($null -eq $ids) { $script:Cache.Transitive[$key] = $null; return $null }
    $arr = [string[]]@($ids)
    $script:Cache.Transitive[$key] = $arr
    return ,$arr   # 빈 배열도 $null이 되지 않도록 단일 객체로 반환
}
#endregion

#region ===== 6. 정책 정규화 (비교 가능한 서명/키 생성) ============================================
function Get-GuestSig($GuestObj) {
    if ($null -eq $GuestObj -or -not $GuestObj.guestOrExternalUserTypes) { return '' }
    $types = ((([string]$GuestObj.guestOrExternalUserTypes) -split ',') | ForEach-Object { $_.Trim() } | Sort-Object) -join ','
    $ten = ''
    if ($GuestObj.externalTenants) {
        $ten = [string]$GuestObj.externalTenants.membershipKind
        $mem = @(Get-Set $GuestObj.externalTenants.members)
        if ($mem.Count) { $ten = $ten + ':' + ($mem -join ',') }
    }
    return "$types|$ten"
}

function Get-SessionSig($S) {
    if ($null -eq $S) { return '' }
    $parts = @()
    if ($S.signInFrequency -and $S.signInFrequency.isEnabled) { $parts += ('SIF:{0}{1}:{2}' -f $S.signInFrequency.value, $S.signInFrequency.type, $S.signInFrequency.frequencyInterval) }
    if ($S.persistentBrowser -and $S.persistentBrowser.isEnabled) { $parts += ('PB:' + $S.persistentBrowser.mode) }
    if ($S.cloudAppSecurity -and $S.cloudAppSecurity.isEnabled) { $parts += ('MDCA:' + $S.cloudAppSecurity.cloudAppSecurityType) }
    if ($S.applicationEnforcedRestrictions -and $S.applicationEnforcedRestrictions.isEnabled) { $parts += 'AER' }
    if ($S.disableResilienceDefaults) { $parts += 'NoResilience' }
    if ($S.continuousAccessEvaluation -and $S.continuousAccessEvaluation.mode) { $parts += ('CAE:' + $S.continuousAccessEvaluation.mode) }
    if ($S.secureSignInSession -and $S.secureSignInSession.isEnabled) { $parts += 'TokenProtection' }
    return (($parts | Sort-Object) -join ',')
}

<#
  정책 1개를 비교 가능한 구조로 변환합니다.
  - ScopeKey   : 사용자/그룹/역할/게스트/워크로드 ID 포함·제외
  - TargetKey  : 대상 리소스(앱)/사용자 작업/인증 컨텍스트/앱 필터
  - CondKey    : 클라이언트 앱, 플랫폼, 위치, 위험, 디바이스 필터, 인증 흐름
  - ControlKey : 부여 제어(연산자 포함) + 세션 제어
  - FullKey    : 위 4개를 합친 값 → 같으면 "완전 중복"
  원본(Raw)은 PSCustomObject 또는 [ordered] 해시테이블 모두 지원 (병합된 신규 정책 재평가용)
#>
function ConvertTo-CANormalized {
    param($Policy, [string]$IdOverride = '')
    $c = $Policy.conditions; $g = $Policy.grantControls
    $u = $null; $ap = $null; $pl = $null; $lo = $null; $dv = $null; $cap = $null
    if ($c) { $u = $c.users; $ap = $c.applications; $pl = $c.platforms; $lo = $c.locations; $dv = $c.devices; $cap = $c.clientApplications }

    $usersInc  = @(Get-Set $u.includeUsers);  $usersExc  = @(Get-Set $u.excludeUsers)
    $groupsInc = @(Get-Set $u.includeGroups); $groupsExc = @(Get-Set $u.excludeGroups)
    $rolesInc  = @(Get-Set $u.includeRoles);  $rolesExc  = @(Get-Set $u.excludeRoles)
    $guestInc  = Get-GuestSig $u.includeGuestsOrExternalUsers
    $guestExc  = Get-GuestSig $u.excludeGuestsOrExternalUsers
    $spInc     = @(Get-Set $cap.includeServicePrincipals); $spExc = @(Get-Set $cap.excludeServicePrincipals)

    $appsInc = @(Get-Set $ap.includeApplications); $appsExc = @(Get-Set $ap.excludeApplications)
    $userActions = J @(Get-Set $ap.includeUserActions)
    $authCtx     = J @(Get-Set $ap.includeAuthenticationContextClassReferences)
    $appFilter = ''
    if ($ap -and $ap.applicationFilter -and $ap.applicationFilter.rule) { $appFilter = ('{0}:{1}' -f $ap.applicationFilter.mode, $ap.applicationFilter.rule) }

    $clientApps = @(Get-Set $c.clientAppTypes)
    if ($clientApps.Count -eq 0 -or $clientApps -contains 'all') { $clientApps = @('all') }
    $platInc = @(Get-Set $pl.includePlatforms); $platExc = @(Get-Set $pl.excludePlatforms)
    $locInc  = @(Get-Set $lo.includeLocations); $locExc  = @(Get-Set $lo.excludeLocations)
    $sir = @(Get-Set $c.signInRiskLevels); $ur = @(Get-Set $c.userRiskLevels); $spr = @(Get-Set $c.servicePrincipalRiskLevels)
    $flows = @()
    if ($c -and $c.authenticationFlows -and $c.authenticationFlows.transferMethods) { $flows = @(Get-Set (([string]$c.authenticationFlows.transferMethods) -split ',')) }
    $dfMode = ''; $dfRule = ''
    if ($dv -and $dv.deviceFilter -and $dv.deviceFilter.rule) { $dfMode = [string]$dv.deviceFilter.mode; $dfRule = [string]$dv.deviceFilter.rule }

    # 부여 제어 → 토큰화 (built-in / authStrength:<id> / tou:<id> / custom:<id>)
    $grant = @()
    if ($g) {
        $grant += @(Get-Set $g.builtInControls)
        if ($g.authenticationStrength -and $g.authenticationStrength.id) { $grant += ('authStrength:' + $g.authenticationStrength.id) }
        foreach ($t in @(Get-Set $g.termsOfUse)) { $grant += ('tou:' + $t) }
        foreach ($t in @(Get-Set $g.customAuthenticationFactors)) { $grant += ('custom:' + $t) }
    }
    $grant = @($grant | Where-Object { $_ } | Sort-Object -Unique)
    $op = 'AND'
    if ($grant.Count -gt 1 -and $g.operator) { $op = ([string]$g.operator).ToUpper() }   # 단일 제어는 연산자 무의미 → AND로 정규화
    $session = Get-SessionSig $Policy.sessionControls

    $state = [string]$Policy.state
    $rank = 0; if ($script:StateRank.ContainsKey($state)) { $rank = $script:StateRank[$state] }
    $id = $IdOverride; if (-not $id) { $id = [string]$Policy.id }

    $scopeInc = 'U+[{0}] G+[{1}] R+[{2}] X+[{3}] SP+[{4}]' -f (J $usersInc), (J $groupsInc), (J $rolesInc), $guestInc, (J $spInc)
    $scopeExc = 'U-[{0}] G-[{1}] R-[{2}] X-[{3}] SP-[{4}]' -f (J $usersExc), (J $groupsExc), (J $rolesExc), $guestExc, (J $spExc)
    $targetKey = 'A+[{0}] A-[{1}] UA[{2}] AC[{3}] AF[{4}]' -f (J $appsInc), (J $appsExc), $userActions, $authCtx, $appFilter
    $condKey = 'CA[{0}] P+[{1}] P-[{2}] L+[{3}] L-[{4}] SR[{5}] UR[{6}] SPR[{7}] DF[{8}:{9}] FL[{10}]' -f (J $clientApps), (J $platInc), (J $platExc), (J $locInc), (J $locExc), (J $sir), (J $ur), (J $spr), $dfMode, $dfRule, (J $flows)
    $controlKey = 'OP[{0}] GR[{1}] S[{2}]' -f $op, (J $grant), $session

    # 삭제된(해석 불가) 사용자/그룹/역할/위치 참조
    $unres = @()
    foreach ($x in @($usersInc + $usersExc + $groupsInc + $groupsExc + $rolesInc + $rolesExc + $locInc + $locExc)) {
        if ((Test-IsGuid $x) -and -not $script:Cache.Names.ContainsKey($x) -and -not $script:WellKnown.ContainsKey($x)) { $unres += $x }
    }

    [pscustomobject]@{
        Id = $id; Name = [string]$Policy.displayName; State = $state; StateRank = $rank
        Created = (ConvertTo-IsoDate $Policy.createdDateTime); Modified = (ConvertTo-IsoDate $Policy.modifiedDateTime)
        UsersInc = $usersInc; UsersExc = $usersExc; GroupsInc = $groupsInc; GroupsExc = $groupsExc
        RolesInc = $rolesInc; RolesExc = $rolesExc; GuestInc = $guestInc; GuestExc = $guestExc; SPInc = $spInc; SPExc = $spExc
        AppsInc = $appsInc; AppsExc = $appsExc; UserActions = $userActions; AuthCtx = $authCtx; AppFilter = $appFilter
        ClientApps = $clientApps; PlatInc = $platInc; PlatExc = $platExc; LocInc = $locInc; LocExc = $locExc
        SignInRisk = $sir; UserRisk = $ur; SPRisk = $spr; AuthFlows = $flows; DFMode = $dfMode; DFRule = $dfRule
        Grant = $grant; GrantOp = $op; IsBlock = ($grant -contains 'block'); Session = $session
        AuthStrength = $(if ($g -and $g.authenticationStrength) { [string]$g.authenticationStrength.id } else { '' })
        ScopeIncKey = $scopeInc; ScopeExcKey = $scopeExc; ScopeKey = ($scopeInc + ' || ' + $scopeExc)
        TargetKey = $targetKey; CondKey = $condKey; ControlKey = $controlKey
        FullKey = ($scopeInc + ' || ' + $scopeExc + ' ## ' + $targetKey + ' ## ' + $condKey + ' ## ' + $controlKey)
        Unresolved = $unres
        Raw = $Policy
    }
}
#endregion

#region ===== 7. 사람이 읽는 텍스트 (리포트용) ====================================================
function Format-IdList($Ids) {
    $x = @($Ids)
    if (-not $x.Count) { return '' }
    return (($x | ForEach-Object { Get-Name $_ }) -join ', ')
}

function Get-StateText([string]$State) {
    switch ($State) {
        'enabled' { return '사용(On)' }
        'enabledForReportingButNotEnforced' { return 'Report-only' }
        'disabled' { return '사용 안 함(Off)' }
        default { return $State }
    }
}

function Get-TokenText([string]$Token, [switch]$Short) {
    $map = @{
        'mfa' = @('MFA 요구', 'MFA'); 'compliantDevice' = @('준수 디바이스 요구', 'Compliant')
        'domainJoinedDevice' = @('Hybrid Entra 조인 디바이스 요구', 'HybridJoin'); 'approvedApplication' = @('승인된 클라이언트 앱 요구', 'ApprovedApp')
        'compliantApplication' = @('앱 보호 정책 요구', 'AppProtection'); 'passwordChange' = @('암호 변경 요구', 'PwdChange'); 'block' = @('액세스 차단', 'Block')
    }
    if ($map.ContainsKey($Token)) { if ($Short) { return $map[$Token][1] } else { return $map[$Token][0] } }
    if ($Token -like 'authStrength:*') {
        $aid = $Token.Substring(13)
        $nm = if ($script:BuiltInAuthStrength.ContainsKey($aid)) { $script:BuiltInAuthStrength[$aid].Name } else { Get-Name $aid }
        if ($Short) { return 'AuthStrength' } else { return "인증 강도: $nm" }
    }
    if ($Token -like 'tou:*') { if ($Short) { return 'ToU' } else { return ('사용 약관: ' + (Get-Name $Token.Substring(4))) } }
    if ($Token -like 'custom:*') { if ($Short) { return 'Custom' } else { return ('사용자 지정 컨트롤: ' + $Token.Substring(7)) } }
    if ($Token -like 'session:*') {
        $s = $Token.Substring(8)
        $sm = @{ 'SIF' = '세션: 로그인 빈도'; 'PB' = '세션: 영구 브라우저'; 'MDCA' = '세션: 앱 제어(MDCA)'; 'AER' = '세션: 앱 적용 제한'; 'CAE' = '세션: 연속 액세스 평가'; 'TokenProtection' = '세션: 토큰 보호'; 'NoResilience' = '세션: 복원력 기본값 해제' }
        if ($sm.ContainsKey($s)) { return $sm[$s] } else { return "세션: $s" }
    }
    return $Token
}

function Get-UsersText($N) {
    $inc = @(); $exc = @()
    if ($N.UsersInc.Count)  { $inc += ('사용자: ' + (Format-IdList $N.UsersInc)) }
    if ($N.GroupsInc.Count) { $inc += ('그룹: ' + (Format-IdList $N.GroupsInc)) }
    if ($N.RolesInc.Count)  { $inc += ('역할: ' + (Format-IdList $N.RolesInc)) }
    if ($N.GuestInc)        { $inc += ('게스트: ' + ($N.GuestInc -split '\|')[0]) }
    if ($N.SPInc.Count)     { $inc += ('워크로드 ID: ' + (Format-IdList $N.SPInc)) }
    if ($N.UsersExc.Count)  { $exc += ('사용자: ' + (Format-IdList $N.UsersExc)) }
    if ($N.GroupsExc.Count) { $exc += ('그룹: ' + (Format-IdList $N.GroupsExc)) }
    if ($N.RolesExc.Count)  { $exc += ('역할: ' + (Format-IdList $N.RolesExc)) }
    if ($N.GuestExc)        { $exc += ('게스트: ' + ($N.GuestExc -split '\|')[0]) }
    $t = '포함 ▶ ' + $(if ($inc.Count) { $inc -join ' / ' } else { '(없음)' })
    if ($exc.Count) { $t += "`n제외 ▶ " + ($exc -join ' / ') }
    return $t
}

function Get-AppsText($N) {
    if ($N.UserActions) { return ('사용자 작업: ' + $N.UserActions) }
    if ($N.AuthCtx) { return ('인증 컨텍스트: ' + $N.AuthCtx) }
    $t = '포함 ▶ ' + $(if ($N.AppsInc.Count) { Format-IdList $N.AppsInc } else { '(없음)' })
    if ($N.AppsExc.Count) { $t += "`n제외 ▶ " + (Format-IdList $N.AppsExc) }
    if ($N.AppFilter) { $t += "`n앱 필터 ▶ " + $N.AppFilter }
    return $t
}

function Get-CondText($N) {
    $l = @()
    if ($N.ClientApps -notcontains 'all') { $l += ('클라이언트 앱: ' + (J $N.ClientApps)) }
    if ($N.PlatInc.Count) { $l += ('플랫폼: ' + (J $N.PlatInc) + $(if ($N.PlatExc.Count) { ' (제외 ' + (J $N.PlatExc) + ')' } else { '' })) }
    if ($N.LocInc.Count) { $l += ('위치: ' + (Format-IdList $N.LocInc) + $(if ($N.LocExc.Count) { ' (제외 ' + (Format-IdList $N.LocExc) + ')' } else { '' })) }
    if ($N.SignInRisk.Count) { $l += ('로그인 위험: ' + (J $N.SignInRisk)) }
    if ($N.UserRisk.Count) { $l += ('사용자 위험: ' + (J $N.UserRisk)) }
    if ($N.SPRisk.Count) { $l += ('서비스 주체 위험: ' + (J $N.SPRisk)) }
    if ($N.DFRule) { $l += ('디바이스 필터(' + $N.DFMode + '): ' + $N.DFRule) }
    if ($N.AuthFlows.Count) { $l += ('인증 흐름: ' + (J $N.AuthFlows)) }
    if (-not $l.Count) { return '조건 없음(모든 조건)' }
    return ($l -join "`n")
}

function Get-GrantText($N) {
    if (-not $N.Grant.Count) { return '(부여 제어 없음)' }
    $sep = if ($N.GrantOp -eq 'OR') { ' OR ' } else { ' AND ' }
    return ((@($N.Grant) | ForEach-Object { Get-TokenText $_ }) -join $sep)
}

function Get-SessionText($N) {
    if (-not $N.Session) { return '' }
    return ((($N.Session -split ',') | ForEach-Object {
        $orig = $_
        $p = $orig -split ':'
        switch ($p[0]) {
            'SIF' { '로그인 빈도 ' + $p[1] }
            'PB' { '영구 브라우저 ' + $p[1] }
            'MDCA' { 'MDCA 앱 제어(' + $p[1] + ')' }
            'AER' { '앱 적용 제한' }
            'CAE' { 'CAE ' + $p[1] }
            'TokenProtection' { '토큰 보호' }
            'NoResilience' { '복원력 기본값 해제' }
            default { $orig }
        }
    }) -join ', ')
}

function Get-ControlText($N) {
    $t = Get-GrantText $N
    $s = Get-SessionText $N
    if ($s) { $t += "`n세션 ▶ " + $s }
    return $t
}
#endregion

#region ===== 8. 비교 엔진 (포함/중첩 판정) ======================================================
<#
  Test-CACovers -B <정책B> -A <정책A>
    "정책 B가 정책 A의 모든 적용 상황에서 A가 요구하는 것 이상을 이미 강제하는가?" → True면 A는 불필요(REDUNDANT)
    1) 상태   : B가 A보다 약하면(예: A=On, B=Report-only) 불가
    2) 대상   : A의 모든 포함 대상이 B에 포함 (사용자→그룹 전이적 멤버십, 그룹→상위 그룹 중첩 반영)
                B의 제외 대상은 A의 제외 대상의 부분집합 (보수적 판정)
    3) 리소스 : B가 All 이거나 A의 앱 ⊆ B의 앱, B의 제외 앱 ⊆ A의 제외 앱
    4) 조건   : 각 조건에서 B가 더 넓음(미구성 = 전체)
    5) 제어   : B를 충족하면 A도 자동 충족 (Block은 모든 제어를 포함, 인증 강도 > MFA, AND/OR 의미 해석)
#>
function Test-StateCover($B, $A) {
    if ($B.State -eq 'disabled' -or $A.State -eq 'disabled') { return $false }
    return ($B.StateRank -ge $A.StateRank)
}

function Test-ScopeCover($B, $A) {
    if (@($A.SPInc).Count -or @($B.SPInc).Count) {
        if (-not (Test-Subset $A.SPInc $B.SPInc) -and $B.SPInc -notcontains 'ServicePrincipalsInMyTenant') { return $false }
    }
    $incOk = $true
    if ($B.UsersInc -contains 'All') { $incOk = $true }
    elseif ($A.UsersInc -contains 'All') { $incOk = $false }
    else {
        foreach ($uid in $A.UsersInc) {
            if ($B.UsersInc -contains $uid) { continue }
            if ($uid -eq 'GuestsOrExternalUsers' -or -not (Test-IsGuid $uid)) { $incOk = $false; break }
            $hit = $false
            foreach ($gid in @(Get-TransitiveGroupIds -Id $uid -Kind user)) { if ($B.GroupsInc -contains $gid) { $hit = $true; break } }
            if (-not $hit) { $incOk = $false; break }
        }
        if ($incOk) {
            foreach ($gid in $A.GroupsInc) {
                if ($B.GroupsInc -contains $gid) { continue }
                $hit = $false
                foreach ($pg in @(Get-TransitiveGroupIds -Id $gid -Kind group)) { if ($B.GroupsInc -contains $pg) { $hit = $true; break } }
                if (-not $hit) { $incOk = $false; break }
            }
        }
        if ($incOk -and -not (Test-Subset $A.RolesInc $B.RolesInc)) { $incOk = $false }
        if ($incOk -and $A.GuestInc -and $A.GuestInc -ne $B.GuestInc) { $incOk = $false }
    }
    if (-not $incOk) { return $false }
    $excOk = (Test-Subset $B.UsersExc $A.UsersExc) -and (Test-Subset $B.GroupsExc $A.GroupsExc) -and (Test-Subset $B.RolesExc $A.RolesExc) -and (Test-Subset $B.SPExc $A.SPExc)
    if ($B.GuestExc -and $B.GuestExc -ne $A.GuestExc) { $excOk = $false }
    if (-not $excOk) { $excOk = Test-ExclusionPrecise $B $A }   # [v1.0.3] 보수적 규칙으로 불성립 시 실제 소속 확인
    return $excOk
}

# [v1.0.3] 제외 범위 정밀 판정
#  B가 A보다 더 많이 제외하더라도, A가 실제로 적용되는 사용자 중 B의 "추가 제외" 대상이 아무도 없으면
#  B는 A의 적용 범위를 여전히 모두 덮는다 → 포함 관계 성립. (A가 All/역할/게스트 대상이면 열거 불가 → 보수적 False)
function Test-ExclusionPrecise($B, $A) {
    if (-not $script:PreciseExclusion) { return $false }
    if ($A.UsersInc -contains 'All' -or @($A.RolesInc).Count -or $A.GuestInc -or @($A.SPInc).Count) { return $false }
    if (-not (Test-Subset $B.SPExc $A.SPExc)) { return $false }
    if ($B.GuestExc -and $B.GuestExc -ne $A.GuestExc) { return $false }
    $xUsers  = @($B.UsersExc  | Where-Object { $A.UsersExc  -notcontains $_ })
    $xGroups = @($B.GroupsExc | Where-Object { $A.GroupsExc -notcontains $_ })
    $xRoles  = @($B.RolesExc  | Where-Object { $A.RolesExc  -notcontains $_ })
    if (@($xUsers | Where-Object { -not (Test-IsGuid $_) }).Count) { return $false }   # GuestsOrExternalUsers 등 특수 값

    # A의 실제 적용 사용자 = 직접 지정 사용자 + 포함 그룹의 전이적 사용자 구성원 - A가 직접 제외한 사용자
    $eff = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($u in $A.UsersInc) { if (Test-IsGuid $u) { [void]$eff.Add([string]$u) } else { return $false } }
    foreach ($g in $A.GroupsInc) {
        $m = Get-GroupUserIds $g
        if ($null -eq $m) { return $false }
        foreach ($u in $m) { [void]$eff.Add([string]$u) }
        if ($eff.Count -gt $script:PreciseMaxUsers) { return $false }
    }
    foreach ($u in $A.UsersExc) { [void]$eff.Remove([string]$u) }
    if ($eff.Count -gt $script:PreciseMaxUsers) { return $false }

    foreach ($u in $eff) {
        if ($xUsers -contains $u) { return $false }
        if ($xGroups.Count) { foreach ($gid in @(Get-TransitiveGroupIds -Id $u -Kind user)) { if ($xGroups -contains $gid) { return $false } } }
        if ($xRoles.Count)  { foreach ($rid in @(Get-UserRoleTemplateIds $u)) { if ($xRoles -contains $rid) { return $false } } }
    }
    $parts = @()
    if ($xUsers.Count)  { $parts += ('사용자: ' + ((@($xUsers)  | ForEach-Object { Get-Name $_ }) -join ', ')) }
    if ($xGroups.Count) { $parts += ('그룹: '   + ((@($xGroups) | ForEach-Object { Get-Name $_ }) -join ', ')) }
    if ($xRoles.Count)  { $parts += ('역할: '   + ((@($xRoles)  | ForEach-Object { Get-Name $_ }) -join ', ')) }
    if ($null -eq $script:Cache.Precise) { $script:Cache.Precise = @{} }
    $script:Cache.Precise[([string]$B.Id + '|' + [string]$A.Id)] = ("[정밀 판정] '{0}'의 추가 제외({1})에 '{2}'의 실제 적용 사용자 {3}명 중 해당자 없음 (현재 멤버십·활성 역할 기준, PIM 적격 역할 미포함)" -f $B.Name, ($parts -join ' / '), $A.Name, $eff.Count)
    return $true
}

function Get-PreciseNote($B, $A) {
    if ($null -eq $script:Cache.Precise) { return '' }
    $k = [string]$B.Id + '|' + [string]$A.Id
    if ($script:Cache.Precise.ContainsKey($k)) { return (' ' + $script:Cache.Precise[$k]) }
    return ''
}

function Test-TargetCover($B, $A) {
    if ($A.UserActions -ne $B.UserActions) { return $false }
    if ($A.AuthCtx -ne $B.AuthCtx) { return $false }
    if ($B.AppFilter -and $B.AppFilter -ne $A.AppFilter) { return $false }
    if (-not $A.UserActions -and -not $A.AuthCtx) {
        $incOk = ($B.AppsInc -contains 'All') -or (($A.AppsInc -notcontains 'All') -and (Test-Subset $A.AppsInc $B.AppsInc))
        if (-not $incOk) { return $false }
    }
    return (Test-Subset $B.AppsExc $A.AppsExc)
}

function Test-DimCover($BVals, $AVals, [string[]]$AllTokens = @()) {
    $bv = @($BVals); $av = @($AVals)
    if ($bv.Count -eq 0) { return $true }                       # B 미구성 = 모든 값
    foreach ($t in $AllTokens) { if ($bv -contains $t) { return $true } }
    if ($av.Count -eq 0) { return $false }                      # A는 전체인데 B는 일부
    foreach ($t in $AllTokens) { if ($av -contains $t) { return $false } }
    return (Test-Subset $av $bv)
}

function Test-ConditionCover($B, $A) {
    if (-not (Test-DimCover $B.ClientApps $A.ClientApps @('all'))) { return $false }
    if (-not (Test-DimCover $B.PlatInc $A.PlatInc @('all'))) { return $false }
    if (-not (Test-Subset $B.PlatExc $A.PlatExc)) { return $false }
    if (-not (Test-DimCover $B.LocInc $A.LocInc @('All'))) { return $false }
    if (-not (Test-Subset $B.LocExc $A.LocExc)) { return $false }
    if (-not (Test-DimCover $B.SignInRisk $A.SignInRisk)) { return $false }
    if (-not (Test-DimCover $B.UserRisk $A.UserRisk)) { return $false }
    if (-not (Test-DimCover $B.SPRisk $A.SPRisk)) { return $false }
    if (-not (Test-DimCover $B.AuthFlows $A.AuthFlows)) { return $false }
    if ($B.DFRule -and ($B.DFRule -ne $A.DFRule -or $B.DFMode -ne $A.DFMode)) { return $false }
    return $true
}

function Test-TokenSatisfiedBy {
    # B가 "반드시 충족시키는" 토큰 집합($Guaranteed)이 A의 토큰 1개를 만족하는가
    param([string]$Token, [string[]]$Guaranteed)
    if ($Guaranteed -contains $Token) { return $true }
    if ($Token -eq 'mfa') {
        foreach ($gt in $Guaranteed) { if ($gt -like 'authStrength:*' -and $script:BuiltInAuthStrength.ContainsKey($gt.Substring(13))) { return $true } }
    }
    if ($Token -like 'authStrength:*') {
        $aid = $Token.Substring(13)
        if ($script:BuiltInAuthStrength.ContainsKey($aid)) {
            foreach ($gt in $Guaranteed) {
                if ($gt -like 'authStrength:*') {
                    $bid = $gt.Substring(13)
                    if ($script:BuiltInAuthStrength.ContainsKey($bid) -and $script:BuiltInAuthStrength[$bid].Rank -ge $script:BuiltInAuthStrength[$aid].Rank) { return $true }
                }
            }
        }
    }
    return $false
}

function Test-ControlCover($B, $A) {
    if ($B.IsBlock) { return $true }
    if ($A.IsBlock) { return $false }
    if ($A.Session -and $A.Session -ne $B.Session) { return $false }
    $aT = @($A.Grant); $bT = @($B.Grant)
    if ($aT.Count -eq 0) { return $true }
    if ($bT.Count -eq 0) { return $false }
    # B의 선택지(Alternatives): AND면 1개(전체 집합), OR면 토큰 각각
    $alts = New-Object System.Collections.ArrayList
    if ($B.GrantOp -eq 'OR') { foreach ($t in $bT) { [void]$alts.Add([string[]]@($t)) } } else { [void]$alts.Add([string[]]$bT) }
    foreach ($alt in $alts) {
        if ($A.GrantOp -eq 'OR') {
            $sat = $false
            foreach ($at in $aT) { if (Test-TokenSatisfiedBy -Token $at -Guaranteed $alt) { $sat = $true; break } }
        } else {
            $sat = $true
            foreach ($at in $aT) { if (-not (Test-TokenSatisfiedBy -Token $at -Guaranteed $alt)) { $sat = $false; break } }
        }
        if (-not $sat) { return $false }
    }
    return $true
}

function Test-CACovers {
    param($B, $A, [switch]$IgnoreScope)
    if ($B.Id -eq $A.Id) { return $false }
    if (-not (Test-StateCover $B $A)) { return $false }
    if (-not (Test-ControlCover $B $A)) { return $false }
    if (-not (Test-TargetCover $B $A)) { return $false }
    if (-not (Test-ConditionCover $B $A)) { return $false }
    if (-not $IgnoreScope -and -not (Test-ScopeCover $B $A)) { return $false }
    return $true
}

function Test-MembersHitGroups($X, $Y) {
    foreach ($uid in $X.UsersInc) {
        if (-not (Test-IsGuid $uid)) { continue }
        foreach ($gid in @(Get-TransitiveGroupIds -Id $uid -Kind user)) { if ($Y.GroupsInc -contains $gid) { return $true } }
    }
    foreach ($gid in $X.GroupsInc) {
        foreach ($pg in @(Get-TransitiveGroupIds -Id $gid -Kind group)) { if ($Y.GroupsInc -contains $pg) { return $true } }
    }
    return $false
}

function Test-ScopeIntersect($A, $B) {
    if ($A.UsersInc -contains 'All' -or $B.UsersInc -contains 'All') { return $true }
    foreach ($x in $A.UsersInc) { if ($B.UsersInc -contains $x) { return $true } }
    foreach ($x in $A.GroupsInc) { if ($B.GroupsInc -contains $x) { return $true } }
    foreach ($x in $A.RolesInc) { if ($B.RolesInc -contains $x) { return $true } }
    if ($A.GuestInc -and $B.GuestInc) { return $true }
    if (Test-MembersHitGroups $A $B) { return $true }
    if (Test-MembersHitGroups $B $A) { return $true }
    return $false
}

function Test-AppIntersect($A, $B) {
    if ($A.UserActions -or $B.UserActions -or $A.AuthCtx -or $B.AuthCtx) { return ($A.UserActions -eq $B.UserActions -and $A.AuthCtx -eq $B.AuthCtx) }
    if ($A.AppsInc -contains 'All' -or $B.AppsInc -contains 'All') { return $true }
    foreach ($x in $A.AppsInc) { if ($B.AppsInc -contains $x) { return $true } }
    return $false
}

function Test-HasMfa($N) {
    if ($N.Grant -contains 'mfa') { return $true }
    foreach ($t in $N.Grant) { if ($t -like 'authStrength:*') { return $true } }
    return $false
}

function Get-PairKey($X, $Y) { return ((@([string]$X.Id, [string]$Y.Id) | Sort-Object) -join '|') }
#endregion

#region ===== 9. HTML 리포트 공통 =================================================================
function New-HtmlTable {
    param([object[]]$Rows, [string[]]$Columns, [string[]]$RawColumns = @(), [switch]$Filter)
    if (-not $Rows -or @($Rows).Count -eq 0) { return '<p class="muted">해당 항목 없음</p>' }
    $script:TableSeq++
    $tid = 't' + $script:TableSeq
    $sb = New-Object System.Text.StringBuilder
    if ($Filter) { [void]$sb.Append('<input class="filter" placeholder="필터(검색어 입력)..." onkeyup="f(this,''' + $tid + ''')">') }
    [void]$sb.Append('<table id="' + $tid + '"><thead><tr>')
    foreach ($c in $Columns) { [void]$sb.Append('<th>' + (ConvertTo-HtmlSafe $c) + '</th>') }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $Rows) {
        [void]$sb.Append('<tr>')
        foreach ($c in $Columns) {
            $v = $r.$c
            if ($v -is [array]) { $v = ($v -join ', ') }
            if ($RawColumns -contains $c) { $cell = [string]$v } else { $cell = (ConvertTo-HtmlSafe $v) -replace "`r?`n", '<br>' }
            [void]$sb.Append('<td>' + $cell + '</td>')
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table>')
    return $sb.ToString()
}

function New-HtmlCard([string]$Number, [string]$Label, [string]$Css = '') {
    return ('<div class="card ' + $Css + '"><div class="n">' + (ConvertTo-HtmlSafe $Number) + '</div><div class="l">' + (ConvertTo-HtmlSafe $Label) + '</div></div>')
}

function Get-SevBadge([string]$Sev) { return ('<span class="sev ' + $Sev + '">' + $Sev + '</span>') }

function Get-UIPathsHtml {
    $rows = Get-UIPathRows
    return ('<h2>결과 확인용 UI 경로 (Microsoft Entra 관리 센터)</h2><div class="ui">https://entra.microsoft.com 에서 아래 경로로 리포트 내용을 직접 대조할 수 있습니다. (메뉴 이름은 포털 업데이트에 따라 "Protection &gt; Conditional Access" 또는 "Entra ID &gt; Conditional Access"로 표시될 수 있습니다.)</div>' + (New-HtmlTable -Rows $rows -Columns @('확인 항목', 'UI 경로', '비고')))
}

function New-HtmlPage {
    param([string]$Title, [string]$Body)
    $css = @'
<style>
body{font-family:"Segoe UI","Malgun Gothic","Apple SD Gothic Neo",Arial,sans-serif;margin:0;background:#f5f7fb;color:#1f2937}
header{background:linear-gradient(90deg,#0f4c81,#0078d4);color:#fff;padding:22px 32px}
header h1{margin:0;font-size:24px} header .sub{opacity:.92;font-size:13px;margin-top:6px}
main{padding:20px 32px 40px}
h2{color:#0f4c81;border-left:5px solid #0078d4;padding-left:10px;margin-top:34px}
h3{color:#334155;margin-top:22px}
.cards{display:flex;flex-wrap:wrap;gap:14px;margin-top:10px}
.card{background:#fff;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.08);padding:14px 18px;min-width:140px}
.card .n{font-size:28px;font-weight:700;color:#0078d4}.card .l{font-size:12px;color:#6b7280;margin-top:2px}
.card.red .n{color:#d13438}.card.green .n{color:#107c10}.card.orange .n{color:#ca5010}
table{border-collapse:collapse;width:100%;background:#fff;font-size:12.5px;margin-top:10px;box-shadow:0 1px 3px rgba(0,0,0,.06)}
th{background:#e8f1fb;color:#0f4c81;text-align:left;padding:8px;position:sticky;top:0}
td{border-top:1px solid #eef0f4;padding:7px 8px;vertical-align:top}
tr:hover td{background:#f9fbff}
.sev{padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600;color:#fff;white-space:nowrap}
.High{background:#d13438}.Medium{background:#ca5010}.Low{background:#0078d4}.Info{background:#8a8886}
.ok{color:#107c10;font-weight:700}.no{color:#d13438;font-weight:700}.unk{color:#ca5010;font-weight:700}.muted{color:#6b7280}
.note{background:#fff8e1;border-left:4px solid #ffb900;padding:10px 14px;margin:12px 0;font-size:13px;line-height:1.6}
.ui{background:#eef6ff;border-left:4px solid #0078d4;padding:10px 14px;margin:12px 0;font-size:13px;line-height:1.6}
details{background:#fff;border-radius:8px;padding:8px 12px;margin:8px 0;box-shadow:0 1px 3px rgba(0,0,0,.06)}
summary{cursor:pointer;font-weight:600;color:#0f4c81}
pre{background:#1e1e1e;color:#d4d4d4;padding:12px;border-radius:6px;overflow:auto;font-size:12px}
.filter{padding:6px 10px;width:340px;border:1px solid #c8d1dc;border-radius:6px;margin-top:8px}
ol li,ul li{margin:4px 0;font-size:13.5px}
footer{color:#6b7280;font-size:12px;padding:16px 32px}
</style>
<script>
function f(inp,id){var q=inp.value.toLowerCase();var rows=document.getElementById(id).getElementsByTagName('tbody')[0].rows;for(var i=0;i<rows.length;i++){rows[i].style.display=rows[i].innerText.toLowerCase().indexOf(q)>-1?'':'none';}}
</script>
'@
    $sub = ('Tenant: {0} ({1}) &nbsp;|&nbsp; Account: {2} &nbsp;|&nbsp; 생성: {3} &nbsp;|&nbsp; CA Optimizer v{4} &nbsp;|&nbsp; PowerShell {5}' -f `
            (ConvertTo-HtmlSafe $script:State.TenantName), (ConvertTo-HtmlSafe $script:State.TenantId), (ConvertTo-HtmlSafe $script:State.Account),
            (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $script:Version, $PSVersionTable.PSVersion)
    return ('<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' +
            (ConvertTo-HtmlSafe $Title) + '</title>' + $css + '</head><body><header><h1>' + (ConvertTo-HtmlSafe $Title) + '</h1><div class="sub">' + $sub +
            '</div></header><main>' + $Body + '</main><footer>본 리포트는 Microsoft Graph의 현재 구성 데이터를 기반으로 한 정적 분석 결과입니다. 변경 전 반드시 Report-only 모드와 What If 도구로 검증하세요.</footer></body></html>')
}

function Save-HtmlReport([string]$BaseName, [string]$Html) {
    Initialize-WorkFolder
    $path = Join-Path $script:ReportDir ('{0}_{1}.html' -f $BaseName, (Get-Date -Format 'yyyyMMdd_HHmmss'))
    [System.IO.File]::WriteAllText($path, $Html, (New-Object System.Text.UTF8Encoding($true)))
    $script:State['Reports'] = @($script:State.Reports) + , ([ordered]@{ Type = $BaseName; Path = $path; Created = (Get-Date).ToString('s') })
    Save-State
    Write-Log "리포트 저장: $path" 'OK'
    Open-File $path
    return $path
}

function Get-PolicyRow($N, [hashtable]$FindingCount = @{}) {
    $fc = 0; if ($FindingCount.ContainsKey($N.Id)) { $fc = $FindingCount[$N.Id] }
    [pscustomobject]@{
        '정책 이름' = $N.Name; '상태' = (Get-StateText $N.State); '사용자/그룹/역할' = (Get-UsersText $N)
        '대상 리소스' = (Get-AppsText $N); '조건' = (Get-CondText $N); '제어(부여/세션)' = (Get-ControlText $N)
        '수정일' = $N.Modified; '관련 Finding' = $fc
    }
}
#endregion

#region ===== 10. [요청 1] 전체 CA 중복/중첩 분석 ==================================================
function New-Finding {
    param([string]$Type, [string]$Severity, [object[]]$Policies, [string]$Detail, [string]$Recommendation)
    [pscustomobject]@{
        Type = $Type; Severity = $Severity; PolicyIds = @($Policies | ForEach-Object { $_.Id })
        '심각도' = (Get-SevBadge $Severity); '유형' = $script:FindingLabel[$Type]
        '관련 정책' = ((@($Policies) | ForEach-Object { '• ' + $_.Name + ' [' + (Get-StateText $_.State) + ']' }) -join "`n")
        '상세' = $Detail; '권고' = $Recommendation
    }
}

# "중복 설정된 CA 항목" : 같은 항목(사용자/그룹/앱/제어/조건 값)이 여러 정책에 반복 설정된 현황
function Get-CAItemRows([object[]]$Norms) {
    $map = @{}
    $add = {
        param($Type, $Value, $PolName)
        $k = "$Type|$Value"
        if (-not $map.ContainsKey($k)) { $map[$k] = [pscustomobject]@{ Type = $Type; Value = $Value; Pols = (New-Object System.Collections.Generic.List[string]) } }
        if (-not $map[$k].Pols.Contains($PolName)) { $map[$k].Pols.Add($PolName) }
    }
    foreach ($n in $Norms) {
        foreach ($x in $n.UsersInc)  { & $add '포함 사용자' (Get-Name $x) $n.Name }
        foreach ($x in $n.GroupsInc) { & $add '포함 그룹' (Get-Name $x) $n.Name }
        foreach ($x in $n.RolesInc)  { & $add '포함 역할' (Get-Name $x) $n.Name }
        foreach ($x in $n.UsersExc)  { & $add '제외 사용자' (Get-Name $x) $n.Name }
        foreach ($x in $n.GroupsExc) { & $add '제외 그룹' (Get-Name $x) $n.Name }
        if ($n.UserActions) { & $add '사용자 작업' $n.UserActions $n.Name } else { foreach ($x in $n.AppsInc) { & $add '대상 리소스(앱)' (Get-Name $x) $n.Name } }
        foreach ($x in $n.Grant)     { & $add '부여 제어' (Get-TokenText $x) $n.Name }
        if ($n.Session) { foreach ($x in ($n.Session -split ',')) { & $add '세션 제어' (Get-TokenText ('session:' + ($x -split ':')[0])) $n.Name } }
        if ($n.ClientApps -notcontains 'all') { & $add '클라이언트 앱' (J $n.ClientApps) $n.Name }
        foreach ($x in $n.LocInc)    { & $add '위치(포함)' (Get-Name $x) $n.Name }
        foreach ($x in $n.PlatInc)   { & $add '플랫폼(포함)' $x $n.Name }
        if ($n.SignInRisk.Count) { & $add '로그인 위험' (J $n.SignInRisk) $n.Name }
        if ($n.UserRisk.Count)   { & $add '사용자 위험' (J $n.UserRisk) $n.Name }
        if ($n.DFRule)           { & $add '디바이스 필터' ($n.DFMode + ': ' + $n.DFRule) $n.Name }
    }
    $rows = foreach ($v in $map.Values) {
        if ($v.Pols.Count -gt 1) {
            [pscustomobject]@{ '항목 유형' = $v.Type; '설정 값' = $v.Value; '정책 수' = $v.Pols.Count; '해당 정책' = (($v.Pols | ForEach-Object { '• ' + $_ }) -join "`n") }
        }
    }
    return @($rows | Sort-Object -Property @{ Expression = { $_.'정책 수' }; Descending = $true }, '항목 유형')
}

# Zero Trust 권장 기준선 대비 현황
# [v1.0.4] 범위 인식 판정
#   ✔ 충족      : 기준을 만족하는 정책이 '사용(On)' 상태이고, 기준이 요구하는 전체 범위(모든 사용자 등)를 대상으로 함
#                 (긴급 계정 등 '제외'는 허용 — 제외 대상은 근거 열에 표시)
#   ◐ 부분 충족 : 기준을 만족하는 정책이 있으나 특정 사용자/그룹만 대상이거나, Report-only(미적용) 상태뿐임
#   ✖ 미충족    : 기준을 만족하는 정책이 없음
#   Scope 값    : All   = 모든 사용자 범위 필요 / Roles = 관리자 역할 대상이면 충분 / Guests = 게스트(또는 모든 사용자) 대상이면 충분
function Test-BaselineScopeFull($N, [string]$Scope) {
    switch ($Scope) {
        'Roles'  { return ($N.RolesInc.Count -gt 0 -or $N.UsersInc -contains 'All') }
        'Guests' { return ([bool]$N.GuestInc -or $N.UsersInc -contains 'GuestsOrExternalUsers' -or $N.UsersInc -contains 'All') }
        default  { return ($N.UsersInc -contains 'All') }
    }
}

function Get-BaselineScopeText($N) {
    if ($N.UsersInc -contains 'All') {
        $t = '모든 사용자'
        $ex = @()
        if ($N.UsersExc.Count)  { $ex += ('사용자 ' + $N.UsersExc.Count) }
        if ($N.GroupsExc.Count) { $ex += ('그룹 ' + $N.GroupsExc.Count) }
        if ($N.RolesExc.Count)  { $ex += ('역할 ' + $N.RolesExc.Count) }
        if ($ex.Count) { $t += (' (제외: ' + ($ex -join ', ') + ')') }
        return $t
    }
    return (((Get-UsersText $N) -split "`n")[0] -replace '^포함 ▶ ', '')
}

function Get-CABaselineRows([object[]]$Active) {
    $rules = @(
        @{ Name = '레거시 인증 차단'; Scope = 'All'; Test = { param($n) $n.IsBlock -and ($n.ClientApps -contains 'exchangeActiveSync' -or $n.ClientApps -contains 'other') } }
        @{ Name = '관리자 역할 MFA/인증 강도'; Scope = 'Roles'; Test = { param($n) $n.RolesInc.Count -gt 0 -and (Test-HasMfa $n) } }
        @{ Name = '모든 사용자 MFA'; Scope = 'All'; Test = { param($n) ($n.UsersInc -contains 'All') -and (Test-HasMfa $n) } }
        @{ Name = 'Azure 관리(Azure Service Management/Admin Portals) MFA'; Scope = 'All'; Test = { param($n) (($n.AppsInc -contains '797f4846-ba00-4fd7-ba43-dac1f8f63013') -or ($n.AppsInc -contains 'MicrosoftAdminPortals') -or ($n.AppsInc -contains 'All')) -and (Test-HasMfa $n) } }
        @{ Name = '로그인 위험 기반 정책'; Scope = 'All'; Test = { param($n) $n.SignInRisk.Count -gt 0 } }
        @{ Name = '사용자 위험 기반 정책'; Scope = 'All'; Test = { param($n) $n.UserRisk.Count -gt 0 } }
        @{ Name = '준수/하이브리드 조인 디바이스 요구'; Scope = 'All'; Test = { param($n) ($n.Grant -contains 'compliantDevice') -or ($n.Grant -contains 'domainJoinedDevice') } }
        @{ Name = '게스트/외부 사용자 MFA'; Scope = 'Guests'; Test = { param($n) ($n.GuestInc -or ($n.UsersInc -contains 'GuestsOrExternalUsers') -or ($n.UsersInc -contains 'All')) -and (Test-HasMfa $n) } }
        @{ Name = '디바이스 코드 흐름 차단'; Scope = 'All'; Test = { param($n) ($n.AuthFlows -contains 'deviceCodeFlow') -and $n.IsBlock } }
    )
    foreach ($r in $rules) {
        $hits = @($Active | Where-Object { & $r.Test $_ })
        $full = @($hits | Where-Object { $_.State -eq 'enabled' -and (Test-BaselineScopeFull $_ $r.Scope) })
        $level = if ($full.Count) { 'Full' } elseif ($hits.Count) { 'Partial' } else { 'None' }
        $why = ''
        if ($level -eq 'Partial') {
            $reasons = @()
            if (@($hits | Where-Object { -not (Test-BaselineScopeFull $_ $r.Scope) }).Count) { $reasons += '일부 사용자/그룹만 대상' }
            if (@($hits | Where-Object { $_.State -ne 'enabled' }).Count) { $reasons += 'Report-only(미적용)' }
            $why = ($reasons -join ' · ')
        }
        $scopeNeed = switch ($r.Scope) { 'Roles' { '관리자 역할' } 'Guests' { '게스트/외부 사용자' } default { '모든 사용자' } }
        [pscustomobject]@{
            '기준(Zero Trust 권장)' = $r.Name
            '요구 범위' = $scopeNeed
            '충족' = $(switch ($level) {
                'Full'    { '<span class="ok">✔ 충족</span>' }
                'Partial' { '<span class="unk">◐ 부분 충족</span><br><small>' + (ConvertTo-HtmlSafe $why) + '</small>' }
                default   { '<span class="no">✖ 미충족</span>' }
            })
            '근거 정책' = ((@($hits) | ForEach-Object { '• ' + $_.Name + '  [' + (Get-StateText $_.State) + ' | 범위: ' + (Get-BaselineScopeText $_) + ']' + $(if ($full -contains $_) { ' ✔' } else { '' }) }) -join "`n")
            Level = $level
            Met = ($level -eq 'Full')
        }
    }
}

function Invoke-CAGlobalAnalysis {
    param([string]$NameFilter = '')
    Write-Title '4. 전체 CA 중복/중첩 분석'
    Assert-Connected
    $script:Cache.Transitive = @{}; $script:Cache.Precise = @{}
    $pols = @(Get-CAPolicySet -NameFilter $NameFilter)
    if (-not $pols.Count) { Write-Log '분석할 CA 정책이 없습니다. (필터 확인)' 'WARN'; return }
    Resolve-CANames -Policies $pols
    $all = @($pols | ForEach-Object { ConvertTo-CANormalized $_ })
    $active = @($all | Where-Object { $_.State -ne 'disabled' })
    $findings = New-Object System.Collections.Generic.List[object]
    $done = @{}   # 이미 보고된 정책 쌍

    Write-Log '① 완전 중복 탐지' 'STEP'
    foreach ($grp in @($all | Group-Object -Property FullKey | Where-Object { $_.Count -gt 1 })) {
        $m = @($grp.Group | Sort-Object -Property @{ Expression = { $_.StateRank }; Descending = $true }, @{ Expression = { $_.Created } })
        $findings.Add((New-Finding -Type 'EXACT_DUPLICATE' -Severity 'High' -Policies $m -Detail ('사용자·리소스·조건·제어가 100% 동일한 정책 {0}개' -f $m.Count) -Recommendation ("'{0}' 1개만 유지하고 나머지는 삭제" -f $m[0].Name)))
        for ($i = 0; $i -lt $m.Count; $i++) { for ($j = $i + 1; $j -lt $m.Count; $j++) { $done[(Get-PairKey $m[$i] $m[$j])] = $true } }
    }

    Write-Log '② 포함 관계(불필요 정책) 탐지 - 중첩 그룹/전이적 멤버십 반영' 'STEP'
    foreach ($a in $active) {
        foreach ($b in $active) {
            if ($a.Id -eq $b.Id) { continue }
            $pk = Get-PairKey $a $b
            if ($done.ContainsKey($pk)) { continue }
            if (Test-CACovers -B $b -A $a) {
                $mutual = Test-CACovers -B $a -A $b
                $detail = if ($mutual) { '두 정책이 의미상 동일(상호 포함) — 표현만 다름' } else { ("'{0}'이(가) 적용되는 모든 경우에 '{1}'이(가) 이미 같거나 더 강한 제어를 적용" -f $a.Name, $b.Name) }
                $detail += (Get-PreciseNote $b $a)
                $findings.Add((New-Finding -Type 'REDUNDANT' -Severity 'High' -Policies @($a, $b) -Detail $detail -Recommendation ("'{0}' 삭제 가능 (기준 정책: '{1}')" -f $a.Name, $b.Name)))
                $done[$pk] = $true
            }
        }
    }

    Write-Log '③ 통합(Merge) 후보 탐지 - 제어/대상/리소스' 'STEP'
    foreach ($grp in @($active | Group-Object -Property { $_.ScopeKey + '##' + $_.TargetKey + '##' + $_.CondKey } | Where-Object { $_.Count -gt 1 })) {
        $m = @($grp.Group)
        if (@($m | ForEach-Object { $_.ControlKey } | Sort-Object -Unique).Count -lt 2) { continue }
        $blocks = @($m | Where-Object { $_.IsBlock }); $others = @($m | Where-Object { -not $_.IsBlock })
        if ($blocks.Count -and $others.Count) {
            $findings.Add((New-Finding -Type 'BLOCK_SHADOW' -Severity 'Medium' -Policies $m -Detail '동일 대상·리소스·조건에 차단 정책이 있어 나머지 허용 제어 정책은 실질적으로 무의미' -Recommendation '차단이 의도라면 허용 제어 정책 정리, 아니라면 차단 정책 범위 재검토'))
        } elseif (@($others | Where-Object { $_.Grant.Count -gt 0 }).Count -gt 1) {
            $orExists = @($others | Where-Object { $_.GrantOp -eq 'OR' }).Count -gt 0
            $rec = if ($orExists) { 'OR 연산자 정책이 포함되어 있어 의미 검토 후 수동 통합' } else { '부여 제어를 AND로 합친 단일 정책으로 통합 (여러 정책 동시 적용 = AND 와 동일 의미)' }
            $findings.Add((New-Finding -Type 'GRANT_MERGE' -Severity 'Medium' -Policies $others -Detail ('대상/리소스/조건이 같고 제어만 다름: ' + ((@($others) | ForEach-Object { Get-GrantText $_ }) -join ' | ')) -Recommendation $rec))
        }
    }
    foreach ($grp in @($active | Where-Object { $_.SPInc.Count -eq 0 } | Group-Object -Property { $_.TargetKey + '##' + $_.CondKey + '##' + $_.ControlKey + '##' + $_.ScopeExcKey + '##' + $_.GuestInc } | Where-Object { $_.Count -gt 1 })) {
        $m = @($grp.Group)
        if (@($m | ForEach-Object { $_.ScopeIncKey } | Sort-Object -Unique).Count -lt 2) { continue }
        if (@($m | Where-Object { $_.UsersInc -contains 'All' }).Count) { continue }   # All 포함 시 포함 관계로 이미 보고
        $findings.Add((New-Finding -Type 'SCOPE_MERGE' -Severity 'Medium' -Policies $m -Detail ('리소스/조건/제어/제외가 같고 포함 대상만 다름: ' + ((@($m) | ForEach-Object { (Format-IdList ($_.GroupsInc + $_.UsersInc + $_.RolesInc)) }) -join ' | ')) -Recommendation '포함 대상(그룹/사용자/역할)을 합친 단일 정책으로 통합'))
    }
    foreach ($grp in @($active | Where-Object { -not $_.UserActions -and -not $_.AuthCtx -and -not $_.AppFilter -and $_.AppsInc -notcontains 'All' } | Group-Object -Property { $_.ScopeKey + '##' + $_.CondKey + '##' + $_.ControlKey + '##' + (J $_.AppsExc) } | Where-Object { $_.Count -gt 1 })) {
        $m = @($grp.Group)
        if (@($m | ForEach-Object { $_.TargetKey } | Sort-Object -Unique).Count -lt 2) { continue }
        $findings.Add((New-Finding -Type 'APP_MERGE' -Severity 'Low' -Policies $m -Detail ('사용자/조건/제어가 같고 대상 리소스만 다름: ' + ((@($m) | ForEach-Object { Format-IdList $_.AppsInc }) -join ' | ')) -Recommendation '대상 리소스를 합친 단일 정책으로 통합'))
    }

    Write-Log '④ 부분 중첩(동일 제어가 겹치는 대상·리소스에 반복) 탐지' 'STEP'
    $ovCount = 0
    for ($i = 0; $i -lt $active.Count; $i++) {
        for ($j = $i + 1; $j -lt $active.Count; $j++) {
            $a = $active[$i]; $b = $active[$j]
            if ($done.ContainsKey((Get-PairKey $a $b))) { continue }
            $shared = @($a.Grant | Where-Object { $b.Grant -contains $_ })
            if (-not $shared.Count) { continue }
            if ((Test-AppIntersect $a $b) -and (Test-ScopeIntersect $a $b)) {
                $ovCount++
                if ($ovCount -le 300) {
                    $findings.Add((New-Finding -Type 'OVERLAP' -Severity 'Low' -Policies @($a, $b) -Detail ('동일 제어(' + ((@($shared) | ForEach-Object { Get-TokenText $_ }) -join ', ') + ')가 겹치는 사용자·리소스에 중복 적용') -Recommendation '정책 체계(페르소나 기반) 재설계 시 하나로 정리 검토'))
                }
            }
        }
    }

    Write-Log '⑤ 위생(Hygiene) 점검' 'STEP'
    foreach ($n in $all) {
        if ($n.State -eq 'disabled') { $findings.Add((New-Finding -Type 'DISABLED' -Severity 'Info' -Policies @($n) -Detail '사용 안 함 상태로 남아 있는 정책' -Recommendation '필요 없으면 백업 후 삭제(관리 복잡도 감소)')) }
        if ($n.State -eq 'enabledForReportingButNotEnforced') { $findings.Add((New-Finding -Type 'REPORT_ONLY' -Severity 'Info' -Policies @($n) -Detail 'Report-only 상태 (실제 미적용)' -Recommendation 'Report-only 인사이트로 영향 확인 후 사용(On) 또는 삭제 결정')) }
        if ($n.Unresolved.Count) { $findings.Add((New-Finding -Type 'UNRESOLVED_REF' -Severity 'Medium' -Policies @($n) -Detail ('삭제되었거나 조회 불가한 객체 참조: ' + ($n.Unresolved -join ', ')) -Recommendation '정책에서 해당 참조 제거')) }
        if ($n.State -eq 'enabled' -and $n.UsersInc -contains 'All' -and $n.UsersExc.Count -eq 0 -and $n.GroupsExc.Count -eq 0) {
            $findings.Add((New-Finding -Type 'NO_BREAKGLASS' -Severity 'High' -Policies @($n) -Detail '모든 사용자 대상 + 제외 없음 → 긴급 액세스(Break-glass) 계정 잠금 위험' -Recommendation '긴급 액세스 계정(또는 그룹)을 제외에 추가'))
        }
    }

    # ---------- HTML ----------
    $fc = @{}
    foreach ($f in $findings) { if ($f.Type -in @('DISABLED', 'REPORT_ONLY')) { continue }; foreach ($pid2 in $f.PolicyIds) { if ($fc.ContainsKey($pid2)) { $fc[$pid2]++ } else { $fc[$pid2] = 1 } } }
    $sevOrder = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2; 'Info' = 3 }
    $sorted = @($findings | Sort-Object -Property @{ Expression = { $sevOrder[$_.Severity] } }, Type)
    $main = @($sorted | Where-Object { $_.Type -notin @('DISABLED', 'REPORT_ONLY', 'OVERLAP') })
    $overlap = @($sorted | Where-Object { $_.Type -eq 'OVERLAP' })
    $hyg = @($sorted | Where-Object { $_.Type -in @('DISABLED', 'REPORT_ONLY') })
    $items = Get-CAItemRows $active
    $baseline = @(Get-CABaselineRows $active)
    $dupPolicyCount = @($fc.Keys).Count

    $body = '<div class="cards">' +
        (New-HtmlCard $all.Count '분석 대상 정책') +
        (New-HtmlCard (@($all | Where-Object { $_.State -eq 'enabled' }).Count) '사용(On)' 'green') +
        (New-HtmlCard (@($all | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' }).Count) 'Report-only' 'orange') +
        (New-HtmlCard (@($all | Where-Object { $_.State -eq 'disabled' }).Count) '사용 안 함(Off)') +
        (New-HtmlCard (@($findings | Where-Object { $_.Type -eq 'EXACT_DUPLICATE' }).Count) '완전 중복 그룹' 'red') +
        (New-HtmlCard (@($findings | Where-Object { $_.Type -eq 'REDUNDANT' }).Count) '포함 관계(불필요)' 'red') +
        (New-HtmlCard (@($findings | Where-Object { $_.Type -like '*_MERGE' }).Count) '통합 후보' 'orange') +
        (New-HtmlCard $dupPolicyCount '중복/최적화 대상 정책 수' 'red') + '</div>'
    if ($NameFilter) { $body += '<div class="note">정책 이름 필터: <b>' + (ConvertTo-HtmlSafe $NameFilter) + '*</b> 로 시작하는 정책만 분석했습니다.</div>' }
    $body += '<h2>1. 중복/최적화 Finding</h2>' + (New-HtmlTable -Rows $main -Columns @('심각도', '유형', '관련 정책', '상세', '권고') -RawColumns @('심각도') -Filter)
    $body += '<h2>2. 중복 설정된 CA 항목 (같은 값이 2개 이상 정책에 반복)</h2><div class="note">예) 같은 그룹이 5개 정책에 포함, "MFA 요구"가 7개 정책에 반복 → 페르소나 기반 통합의 근거입니다. 긴급 계정 "제외" 항목의 반복은 정상입니다.</div>' +
             (New-HtmlTable -Rows $items -Columns @('항목 유형', '설정 값', '정책 수', '해당 정책') -Filter)
    $body += '<h2>3. 부분 중첩 (참고)</h2>' + (New-HtmlTable -Rows $overlap -Columns @('심각도', '유형', '관련 정책', '상세', '권고') -RawColumns @('심각도') -Filter)
    $body += '<h2>4. 정책 인벤토리</h2>' + (New-HtmlTable -Rows @($all | Sort-Object Name | ForEach-Object { Get-PolicyRow $_ $fc }) -Columns @('정책 이름', '상태', '사용자/그룹/역할', '대상 리소스', '조건', '제어(부여/세션)', '수정일', '관련 Finding') -Filter)
    $body += '<h2>5. Zero Trust 기준선 점검</h2><div class="note">[v1.0.4] <b>✔ 충족</b> = 요구 범위 전체(모든 사용자 등, 긴급 계정 제외 허용)를 대상으로 하는 <b>사용(On)</b> 정책 존재 / <b>◐ 부분 충족</b> = 일부 사용자·그룹만 대상이거나 Report-only뿐 / <b>✖ 미충족</b> = 해당 정책 없음. 근거 정책 끝의 ✔ 표시는 충족 판정에 사용된 정책입니다.</div>' + (New-HtmlTable -Rows $baseline -Columns @('기준(Zero Trust 권장)', '요구 범위', '충족', '근거 정책') -RawColumns @('충족'))
    $body += '<h2>6. 상태 정보 (비활성 / Report-only)</h2>' + (New-HtmlTable -Rows $hyg -Columns @('심각도', '유형', '관련 정책', '상세', '권고') -RawColumns @('심각도'))
    $body += '<h2>판정 기준</h2><div class="note"><b>완전 중복</b>: 포함/제외 대상, 리소스, 조건, 부여·세션 제어가 모두 동일.<br><b>포함 관계</b>: 정책 B가 A의 모든 적용 범위(중첩 그룹·전이적 멤버십 포함)를 덮고, 같거나 더 강한 제어를 적용(Block ⊇ 모든 제어, 인증 강도 ⊇ MFA, AND/OR 의미 해석). B의 제외 대상이 A보다 넓으면 원칙적으로 "포함 아님"이나, [v1.0.3 정밀 판정] A가 특정 사용자/그룹 대상이면 A의 실제 적용 사용자 중 B의 추가 제외(사용자/그룹/역할) 해당자가 없을 때 "포함"으로 판정(근거에 [정밀 판정] 표시).<br><b>통합 후보</b>: 한 축(제어/대상/리소스)만 다른 정책 묶음 — 여러 정책 동시 적용은 AND이므로 의미 변화 없이 통합 가능.<br><b>주의</b>: 동적 그룹/PIM 적격 역할은 현재 시점 기준이며, 최종 변경은 Report-only + What If로 검증하세요.</div>'
    $body += Get-UIPathsHtml

    $html = New-HtmlPage -Title 'Conditional Access 중복/중첩 분석 리포트' -Body $body
    $path = Save-HtmlReport 'CA_DuplicateAnalysis' $html

    # Finding CSV (Excel 분석용)
    $csv = [System.IO.Path]::ChangeExtension($path, '.csv')
    $findings | Select-Object Severity, @{ n = 'Type'; e = { $_.Type } }, @{ n = 'TypeLabel'; e = { $_.'유형' } }, @{ n = 'Policies'; e = { $_.'관련 정책' -replace "`n", ' ' } }, @{ n = 'Detail'; e = { $_.'상세' } }, @{ n = 'Recommendation'; e = { $_.'권고' } } |
        Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding $(if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' })
    $script:State['LastAnalysisCsv'] = $csv

    Write-Host ''
    @($findings | Group-Object Type | Select-Object @{ n = '유형'; e = { $script:FindingLabel[$_.Name] } }, Count | Sort-Object Count -Descending) | Format-Table -AutoSize | Out-String | Write-Host
    Set-StepDone 'Analysis' ("정책 {0}개, Finding {1}건{2}" -f $all.Count, $findings.Count, $(if ($NameFilter) { ", 필터=$NameFilter" } else { '' }))
}
#endregion

#region ===== 11. [요청 2] 특정 사용자/그룹/디바이스(Entra 객체) 대상 분석 ===========================
function New-ApplyResult([string]$Status, [string]$Reason) {
    [pscustomobject]@{ Status = $Status; Reason = $Reason; Applies = ($Status -eq 'Applies') }
}

function Get-CAPlatform([string]$Os) {
    switch -Regex ($Os) {
        '(?i)windows'           { return 'windows' }
        '(?i)ios|iphone|ipad'   { return 'iOS' }
        '(?i)android'           { return 'android' }
        '(?i)mac'               { return 'macOS' }
        '(?i)linux'             { return 'linux' }
        default                 { return 'unknown' }
    }
}

function Get-CAUserContext([string]$Id) {
    $u = Invoke-CAGraph -Uri ('v1.0/users/{0}?$select=id,displayName,userPrincipalName,userType,accountEnabled' -f $Id)
    $mem = @(Invoke-CAGraph -Uri ('v1.0/users/{0}/transitiveMemberOf?$top=999' -f $Id) -All)
    $groups = @($mem | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.group' })
    $roles  = @($mem | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.directoryRole' })
    foreach ($g in $groups) { $script:Cache.Names[[string]$g.id] = [string]$g.displayName }
    $script:Cache.Transitive["user|$Id"] = @($groups | ForEach-Object { [string]$_.id })
    $script:Cache.Transitive["role|$Id"] = @($roles | ForEach-Object { [string]$_.roleTemplateId })
    [pscustomobject]@{
        Kind = 'user'; Id = [string]$u.id; Name = ('{0} ({1})' -f $u.displayName, $u.userPrincipalName); UserType = [string]$u.userType
        GroupIds = @($groups | ForEach-Object { [string]$_.id }); RoleIds = @($roles | ForEach-Object { [string]$_.roleTemplateId }); ParentIds = @()
        Device = $null; Owner = $null; Platform = ''
        Detail = ('유형: {0} | 계정 사용: {1} | 전이적 그룹 {2}개 | 활성 디렉터리 역할 {3}개' -f $u.userType, $u.accountEnabled, $groups.Count, $roles.Count)
        Extra = ('소속 그룹(전이적): ' + ((@($groups) | ForEach-Object { $_.displayName }) -join ', '))
    }
}

function Get-CAGroupContext([string]$Id) {
    $g = Invoke-CAGraph -Uri ('v1.0/groups/{0}?$select=id,displayName,groupTypes,membershipRule,securityEnabled' -f $Id)
    $parents = @(Invoke-CAGraph -Uri ('v1.0/groups/{0}/transitiveMemberOf?$top=999' -f $Id) -All | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.group' })
    $members = @(Invoke-CAGraph -Uri ('v1.0/groups/{0}/transitiveMembers?$select=id&$top=999' -f $Id) -All)
    foreach ($p in $parents) { $script:Cache.Names[[string]$p.id] = [string]$p.displayName }
    $script:Cache.Names[[string]$g.id] = [string]$g.displayName
    $script:Cache.Transitive["group|$Id"] = @($parents | ForEach-Object { [string]$_.id })
    $kindTxt = if (@($g.groupTypes) -contains 'DynamicMembership') { '동적(' + $g.membershipRule + ')' } else { '할당' }
    [pscustomobject]@{
        Kind = 'group'; Id = [string]$g.id; Name = [string]$g.displayName; UserType = ''
        GroupIds = @(); RoleIds = @(); ParentIds = @($parents | ForEach-Object { [string]$_.id })
        Device = $null; Owner = $null; Platform = ''
        Detail = ('멤버십: {0} | 전이적 구성원 {1}명/개 | 상위 그룹 {2}개' -f $kindTxt, $members.Count, $parents.Count)
        Extra = ('상위 그룹(중첩): ' + ((@($parents) | ForEach-Object { $_.displayName }) -join ', '))
    }
}

function Get-CADeviceContext([string]$Id) {
    try {
        $d = Invoke-CAGraph -Uri ('v1.0/devices/{0}?$select=id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,isCompliant,isManaged,manufacturer,model,profileType,mdmAppId,physicalIds,enrollmentProfileName,deviceOwnership,extensionAttributes,systemLabels' -f $Id)
    } catch {
        $d = Invoke-CAGraph -Uri ('v1.0/devices/{0}' -f $Id)
    }
    $ownerCtx = $null
    try {
        $own = @((Invoke-CAGraph -Uri ('v1.0/devices/{0}/registeredOwners' -f $Id)).value | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.user' }) | Select-Object -First 1
        if ($own) { $ownerCtx = Get-CAUserContext ([string]$own.id) }
    } catch { }
    [pscustomobject]@{
        Kind = 'device'; Id = [string]$d.id; Name = [string]$d.displayName; UserType = ''
        GroupIds = @(); RoleIds = @(); ParentIds = @()
        Device = $d; Owner = $ownerCtx; Platform = (Get-CAPlatform ([string]$d.operatingSystem))
        Detail = ('OS: {0} {1} | 조인 유형: {2} | 준수: {3} | 관리: {4}' -f $d.operatingSystem, $d.operatingSystemVersion, $d.trustType, $d.isCompliant, $d.isManaged)
        Extra = $(if ($ownerCtx) { '등록 소유자: ' + $ownerCtx.Name + ' (소유자 기준 사용자 조건도 함께 평가)' } else { '등록 소유자 없음 → 디바이스 조건만 평가(사용자 범위는 로그인 사용자에 따라 달라짐)' })
    }
}

# 시뮬레이션 디바이스: simdevice:displayName=CAOPT-KIOSK-01&operatingSystem=Windows&trustType=AzureAD&isCompliant=false
function New-SimDeviceContext([string]$Spec) {
    $h = [ordered]@{ displayName = 'SIMULATED-DEVICE'; operatingSystem = 'Windows'; trustType = 'AzureAD'; isCompliant = $false; isManaged = $false }
    $ext = [ordered]@{}
    foreach ($pair in ($Spec -split '&')) {
        if ($pair -match '^\s*([^=]+?)\s*=\s*(.*)$') {
            $k = $Matches[1]; $v = $Matches[2].Trim()
            if ($v -match '^(?i)(true|false)$') { $v = [bool]::Parse($v) }
            if ($k -match '^(?i)extensionAttribute\d+$') { $ext[$k] = $v } else { $h[$k] = $v }
        }
    }
    $h['extensionAttributes'] = [pscustomobject]$ext
    $d = [pscustomobject]$h
    [pscustomobject]@{
        Kind = 'device'; Id = '(simulated)'; Name = ('{0} [시뮬레이션]' -f $d.displayName); UserType = ''
        GroupIds = @(); RoleIds = @(); ParentIds = @()
        Device = $d; Owner = $null; Platform = (Get-CAPlatform ([string]$d.operatingSystem))
        Detail = ('OS: {0} | 조인 유형: {1} | 준수: {2} (입력값 기반 가상 디바이스)' -f $d.operatingSystem, $d.trustType, $d.isCompliant)
        Extra = '실제 디바이스 없이 디바이스 필터/플랫폼 조건을 검증하기 위한 시뮬레이션'
    }
}

# ---- 디바이스 필터 규칙 평가기 (CA device filter 문법의 주요 연산자 지원) ----
function Get-DeviceAttr($Dev, [string]$Attr) {
    if ($Attr -match '^(?i)extensionAttribute\d+$') {
        if ($Dev.extensionAttributes) { return $Dev.extensionAttributes.$Attr }
        return $null
    }
    return $Dev.$Attr
}

function Test-DeviceClause([string]$Clause, $Dev) {
    $c = $Clause.Trim()
    if ($c -notmatch '^(?i)device\.(\w+)\s+-(\w+)\s+(.+)$') { return $null }
    $attr = $Matches[1]; $op = $Matches[2].ToLower(); $rawVal = $Matches[3].Trim()
    if ($rawVal.StartsWith('[')) { $vals = @([regex]::Matches($rawVal, '"([^"]*)"') | ForEach-Object { $_.Groups[1].Value }) }
    elseif ($rawVal -match '^"(.*)"$') { $vals = @($Matches[1]) }
    else { $vals = @($rawVal) }
    $actual = @(Get-DeviceAttr $Dev $attr | ForEach-Object { [string]$_ })
    if (-not $actual.Count) { $actual = @('') }
    $v = [string]$vals[0]
    $ic = [System.StringComparison]::OrdinalIgnoreCase
    switch ($op) {
        'eq'            { return [bool](@($actual | Where-Object { $_ -ieq $v }).Count) }
        'ne'            { return -not [bool](@($actual | Where-Object { $_ -ieq $v }).Count) }
        'startswith'    { return [bool](@($actual | Where-Object { $_.StartsWith($v, $ic) }).Count) }
        'notstartswith' { return -not [bool](@($actual | Where-Object { $_.StartsWith($v, $ic) }).Count) }
        'endswith'      { return [bool](@($actual | Where-Object { $_.EndsWith($v, $ic) }).Count) }
        'notendswith'   { return -not [bool](@($actual | Where-Object { $_.EndsWith($v, $ic) }).Count) }
        'contains'      { return [bool](@($actual | Where-Object { $_.IndexOf($v, $ic) -ge 0 }).Count) }
        'notcontains'   { return -not [bool](@($actual | Where-Object { $_.IndexOf($v, $ic) -ge 0 }).Count) }
        'in'            { return [bool](@($actual | Where-Object { $vals -contains $_ }).Count) }
        'notin'         { return -not [bool](@($actual | Where-Object { $vals -contains $_ }).Count) }
        default         { return $null }
    }
}

function Test-DeviceFilterRule([string]$Rule, $Dev) {
    # 괄호는 단순화(AND 우선 → OR) 처리. 복잡한 중첩 괄호는 근사 평가이므로 리포트에 규칙 원문을 함께 표기
    if (-not $Rule) { return $null }
    $r = $Rule -replace '[()]', ' '
    $unknown = $false
    foreach ($orPart in [regex]::Split($r, '\s+-or\s+', 'IgnoreCase')) {
        $all = $true
        foreach ($cl in [regex]::Split($orPart, '\s+-and\s+', 'IgnoreCase')) {
            $res = Test-DeviceClause $cl $Dev
            if ($null -eq $res) { $unknown = $true; $all = $false; break }
            if (-not $res) { $all = $false; break }
        }
        if ($all) { return $true }
    }
    if ($unknown) { return $null }
    return $false
}

# ---- 적용 판정 ----
function Test-CAApplyToUser($N, $Ctx) {
    if ($N.UsersInc.Count -eq 0 -and $N.GroupsInc.Count -eq 0 -and $N.RolesInc.Count -eq 0 -and -not $N.GuestInc) { return (New-ApplyResult 'NotApplies' '사용자 대상 없음(워크로드 ID 정책 등)') }
    $inc = @(); $exc = @()
    $isGuest = ($Ctx.UserType -eq 'Guest')
    if ($N.UsersInc -contains 'All') { $inc += '모든 사용자' }
    if ($N.UsersInc -contains $Ctx.Id) { $inc += '사용자 직접 지정' }
    foreach ($x in $N.GroupsInc) { if ($Ctx.GroupIds -contains $x) { $inc += ('그룹 ' + (Get-Name $x)) } }
    foreach ($x in $N.RolesInc) { if ($Ctx.RoleIds -contains $x) { $inc += ('역할 ' + (Get-Name $x)) } }
    if ($isGuest -and ($N.GuestInc -or $N.UsersInc -contains 'GuestsOrExternalUsers')) { $inc += '게스트/외부 사용자' }
    if ($N.UsersExc -contains $Ctx.Id) { $exc += '사용자 직접 제외' }
    foreach ($x in $N.GroupsExc) { if ($Ctx.GroupIds -contains $x) { $exc += ('그룹 ' + (Get-Name $x)) } }
    foreach ($x in $N.RolesExc) { if ($Ctx.RoleIds -contains $x) { $exc += ('역할 ' + (Get-Name $x)) } }
    if ($isGuest -and ($N.GuestExc -or $N.UsersExc -contains 'GuestsOrExternalUsers')) { $exc += '게스트/외부 사용자' }
    if ($inc.Count -and $exc.Count) { return (New-ApplyResult 'Excluded' ('제외: ' + ($exc -join ', ') + ' (포함 사유: ' + ($inc -join ', ') + ')')) }
    if ($inc.Count) { return (New-ApplyResult 'Applies' ('포함: ' + ($inc -join ', '))) }
    return (New-ApplyResult 'NotApplies' '포함 대상 아님')
}

function Test-CAApplyToGroup($N, $Ctx) {
    $inc = @(); $exc = @()
    if ($N.UsersInc -contains 'All') { $inc += '모든 사용자(그룹 구성원 포함)' }
    if ($N.GroupsInc -contains $Ctx.Id) { $inc += '그룹 직접 지정' }
    foreach ($x in $N.GroupsInc) { if ($Ctx.ParentIds -contains $x) { $inc += ('상위 그룹 경유(중첩): ' + (Get-Name $x)) } }
    if ($N.GroupsExc -contains $Ctx.Id) { $exc += '그룹 직접 제외' }
    foreach ($x in $N.GroupsExc) { if ($Ctx.ParentIds -contains $x) { $exc += ('상위 그룹 제외: ' + (Get-Name $x)) } }
    $partial = @()
    if ($N.UsersInc.Count -and $N.UsersInc -notcontains 'All') { $partial += '개별 사용자 지정' }
    if ($N.RolesInc.Count) { $partial += '역할 지정' }
    if ($inc.Count -and $exc.Count) { return (New-ApplyResult 'Excluded' ('제외: ' + ($exc -join ', '))) }
    if ($inc.Count) { return (New-ApplyResult 'Applies' ('포함: ' + ($inc -join ', '))) }
    if ($partial.Count) { return (New-ApplyResult 'Unknown' ('구성원 일부만 해당 가능(' + ($partial -join ', ') + ') → 사용자 단위 분석 권장')) }
    return (New-ApplyResult 'NotApplies' '포함 대상 아님')
}

function Test-CAApplyToDevice($N, $Ctx) {
    $reasons = @()
    $plat = $Ctx.Platform
    if ($N.PlatInc.Count) {
        if (-not ($N.PlatInc -contains 'all' -or $N.PlatInc -contains $plat)) { return (New-ApplyResult 'NotApplies' ('플랫폼 조건 불일치(' + $plat + ')')) }
        $reasons += ('플랫폼 포함(' + $plat + ')')
    }
    if ($N.PlatExc -contains $plat) { return (New-ApplyResult 'Excluded' ('플랫폼 제외(' + $plat + ')')) }
    if ($N.DFRule) {
        $m = Test-DeviceFilterRule -Rule $N.DFRule -Dev $Ctx.Device
        if ($null -eq $m) { return (New-ApplyResult 'Unknown' ('디바이스 필터 자동 해석 불가 → 수동 확인: ' + $N.DFRule)) }
        if ($N.DFMode -eq 'include') {
            if ($m) { $reasons += '디바이스 필터 일치(include)' } else { return (New-ApplyResult 'NotApplies' '디바이스 필터 불일치(include)') }
        } else {
            if ($m) { return (New-ApplyResult 'Excluded' '디바이스 필터 일치(exclude)') } else { $reasons += '디바이스 필터 불일치(exclude 모드 → 적용)' }
        }
    }
    if (-not $reasons.Count) { $reasons += '디바이스 조건 없음(모든 디바이스)' }
    if ($Ctx.Owner) {
        $ur = Test-CAApplyToUser $N $Ctx.Owner
        $who = if ($Ctx.Kind -eq 'signin') { '로그인 사용자' } else { '소유자' }
        if ($ur.Status -ne 'Applies') { return (New-ApplyResult $ur.Status ('디바이스 조건 충족, ' + $who + ' 기준: ' + $ur.Reason)) }
        $reasons += ($who + ' ' + $ur.Reason)
    } else {
        $reasons += ('사용자 범위 미평가(디바이스 단독) → ' + ((Get-UsersText $N) -split "`n")[0])
    }
    return (New-ApplyResult 'Applies' ($reasons -join '; '))
}

function Test-CAApplies($N, $Ctx) {
    switch ($Ctx.Kind) {
        'user'   { return (Test-CAApplyToUser $N $Ctx) }
        'group'  { return (Test-CAApplyToGroup $N $Ctx) }
        'device' { return (Test-CAApplyToDevice $N $Ctx) }
        'signin' { return (Test-CAApplyToDevice $N $Ctx) }   # [v1.0.4] Owner = 입력 사용자 → 사용자 조건 AND 디바이스 조건
    }
    return (New-ApplyResult 'Unknown' '알 수 없는 객체 유형')
}

function Get-ExpectedOutcome($N, $Ctx) {
    $t = ''
    if ($N.IsBlock) { $t = '액세스 차단' }
    elseif (-not $N.Grant.Count) { $t = '세션 제어만 적용' }
    else {
        $parts = @()
        foreach ($g in $N.Grant) {
            $txt = Get-TokenText $g
            if ($Ctx.Kind -in @('device', 'signin') -and $Ctx.Device) {
                if ($g -eq 'compliantDevice') { $txt += $(if ($Ctx.Device.isCompliant -eq $true) { ' (충족)' } else { ' (미충족)' }) }
                if ($g -eq 'domainJoinedDevice') { $txt += $(if ($Ctx.Device.trustType -eq 'ServerAd') { ' (충족)' } else { ' (미충족)' }) }
            }
            $parts += $txt
        }
        $t = ($parts -join $(if ($N.GrantOp -eq 'OR') { ' OR ' } else { ' AND ' }))
    }
    if ($N.State -eq 'enabledForReportingButNotEnforced') { $t += ' [Report-only: 로그만 기록]' }
    return $t
}

function Get-StatusHtml([string]$Status) {
    switch ($Status) {
        'Applies'    { return '<span class="ok">✔ 적용</span>' }
        'Excluded'   { return '<span class="unk">⊘ 제외</span>' }
        'NotApplies' { return '<span class="muted">✖ 미적용</span>' }
        default      { return '<span class="unk">? 확인 필요</span>' }
    }
}

# 대상 1개에 적용되는 정책들 간 중복 항목 (같은 제어가 2개 이상 정책에서 반복)
function Get-TargetDuplicateRows([object[]]$Applied) {
    $map = @{}
    foreach ($n in $Applied) {
        $tokens = @($n.Grant)
        if ($n.Session) { $tokens += @(($n.Session -split ',') | ForEach-Object { 'session:' + ($_ -split ':')[0] }) }
        foreach ($t in ($tokens | Sort-Object -Unique)) {
            if (-not $map.ContainsKey($t)) { $map[$t] = New-Object System.Collections.Generic.List[object] }
            $map[$t].Add($n)
        }
    }
    $rows = foreach ($k in @($map.Keys)) {
        if ($map[$k].Count -gt 1) {
            [pscustomobject]@{
                '중복 항목' = (Get-TokenText $k); '정책 수' = $map[$k].Count
                '정책 (리소스 / 조건)' = ((@($map[$k]) | ForEach-Object { '• ' + $_.Name + '  →  [' + ((Get-AppsText $_) -replace "`n", ' ') + '] / [' + ((Get-CondText $_) -replace "`n", ' ') + ']' }) -join "`n")
            }
        }
    }
    return @($rows | Sort-Object -Property @{ Expression = { $_.'정책 수' }; Descending = $true })
}

function Get-TargetRedundantRows([object[]]$Applied) {
    $rows = New-Object System.Collections.Generic.List[object]
    $done = @{}
    foreach ($a in $Applied) {
        foreach ($b in $Applied) {
            if ($a.Id -eq $b.Id) { continue }
            $pk = Get-PairKey $a $b
            if ($done.ContainsKey($pk)) { continue }
            if (Test-CACovers -B $b -A $a -IgnoreScope) {
                $rows.Add([pscustomobject]@{ '불필요(포함되는) 정책' = $a.Name; '기준(포함하는) 정책' = $b.Name; '근거' = ('이 대상 기준으로 [' + ((Get-ControlText $b) -replace "`n", ' ') + '] 가 [' + ((Get-ControlText $a) -replace "`n", ' ') + '] 를 이미 충족') })
                $done[$pk] = $true
            }
        }
    }
    return $rows.ToArray()
}

# [v1.0.4] 사용자 × 디바이스 결합 로그인 시뮬레이션
#   입력: <사용자> | <디바이스>   예) user01@contoso.com | simdevice:displayName=KIOSK-01&operatingSystem=Windows&isCompliant=false
#         <디바이스>는 simdevice:..., device:<이름>, 디바이스 ObjectId/deviceId 모두 가능
#   → "이 사용자가 이 디바이스로 로그인할 때" 사용자 조건(직접/그룹/중첩/역할/게스트/제외)과
#     디바이스 조건(플랫폼/디바이스 필터)을 AND로 동시에 평가 → 디바이스 단독 분석의 과대 집계 해소
function New-SignInContext($UserCtx, $DevCtx) {
    [pscustomobject]@{
        Kind = 'signin'; Id = ('{0}|{1}' -f $UserCtx.Id, $DevCtx.Id); Name = ('{0} ⇄ {1}' -f $UserCtx.Name, $DevCtx.Name); UserType = $UserCtx.UserType
        GroupIds = $UserCtx.GroupIds; RoleIds = $UserCtx.RoleIds; ParentIds = @()
        Device = $DevCtx.Device; Owner = $UserCtx; Platform = $DevCtx.Platform; User = $UserCtx
        Detail = ('[사용자] {0} | [디바이스] {1}' -f $UserCtx.Detail, $DevCtx.Detail)
        Extra = ('로그인 시뮬레이션: 사용자 조건과 디바이스 조건을 동시에 평가 (등록 소유자와 무관하게 입력한 사용자로 평가) | ' + $UserCtx.Extra)
    }
}

function Resolve-CATarget([string]$Token) {
    $t = $Token.Trim().Trim('"').Trim("'")
    if (-not $t) { return $null }
    if ($t -match '^(.+?)\s*\|\s*(.+)$') {
        $uTok = $Matches[1]; $dTok = $Matches[2]
        if ($uTok -notmatch '^(?i)user:') { $uTok = 'user:' + $uTok }
        if ($dTok -notmatch '^(?i)(simdevice|device):') { $dTok = 'device:' + $dTok }
        $uc = Resolve-CATarget $uTok
        $dc = Resolve-CATarget $dTok
        if (-not $uc -or $uc.Kind -ne 'user') { Write-Log ("결합 입력의 사용자를 찾지 못함: {0}" -f $Matches[1]) 'WARN'; return $null }
        if (-not $dc -or $dc.Kind -ne 'device') { Write-Log ("결합 입력의 디바이스를 찾지 못함: {0}" -f $dTok) 'WARN'; return $null }
        return (New-SignInContext $uc $dc)
    }
    if ($t -match '^(?i)simdevice:(.+)$') { return (New-SimDeviceContext $Matches[1]) }
    $hint = ''
    if ($t -match '^(?i)(user|group|device):(.+)$') { $hint = $Matches[1].ToLower(); $t = $Matches[2].Trim() }
    $kind = ''; $id = ''
    if (Test-IsGuid $t) {
        $r = Invoke-CAGraph -Method POST -Uri 'v1.0/directoryObjects/getByIds' -Body @{ ids = @($t); types = @('user', 'group', 'device') }
        $o = @($r.value) | Select-Object -First 1
        if ($o) { $kind = ([string]$o.'@odata.type').Replace('#microsoft.graph.', ''); $id = [string]$o.id }
        elseif ($hint -in @('', 'device')) {
            # Object ID가 아니라 디바이스 ID(deviceId)일 수 있음
            $d = @((Invoke-CAGraph -Uri ('v1.0/devices?$filter=deviceId eq ''{0}''&$select=id' -f $t)).value) | Select-Object -First 1
            if ($d) { $kind = 'device'; $id = [string]$d.id }
        }
    } elseif ($t -like '*@*' -and $hint -in @('', 'user')) {
        try { $o = Invoke-CAGraph -Uri ('v1.0/users/{0}?$select=id' -f [uri]::EscapeDataString($t)); $kind = 'user'; $id = [string]$o.id } catch { }
    }
    if (-not $id) {
        $esc = $t.Replace("'", "''")
        $order = if ($hint) { @($hint) } else { @('group', 'device', 'user') }
        foreach ($k in $order) {
            $seg = switch ($k) { 'group' { 'groups' } 'device' { 'devices' } default { 'users' } }
            $r = Invoke-CAGraph -Uri ('v1.0/{0}?$filter=displayName eq ''{1}''&$select=id,displayName' -f $seg, $esc)
            $hits = @($r.value)
            if ($hits.Count -ge 1) {
                if ($hits.Count -gt 1) { Write-Log ("'{0}' 이름의 {1} {2}개 → 첫 번째 사용 (정확히 하려면 ObjectId 입력)" -f $t, $k, $hits.Count) 'WARN' }
                $kind = $k; $id = [string]$hits[0].id; break
            }
        }
    }
    if (-not $id) { return $null }
    switch ($kind) {
        'user'   { return (Get-CAUserContext $id) }
        'group'  { return (Get-CAGroupContext $id) }
        'device' { return (Get-CADeviceContext $id) }
    }
    Write-Log "지원하지 않는 객체 유형: $kind" 'WARN'
    return $null
}

function Read-TargetInputs {
    Write-Host ''
    Write-Host '입력 형식 (여러 개는 , 또는 ; 로 구분 / 파일 경로 입력 가능)' -ForegroundColor Cyan
    Write-Host '  - 사용자 UPN       : user01@contoso.com'
    Write-Host '  - ObjectId(GUID)   : 사용자/그룹/디바이스 자동 판별 (디바이스의 deviceId도 가능)'
    Write-Host '  - 표시 이름        : Sales Team  (그룹→디바이스→사용자 순 검색, 접두어 user:/group:/device: 로 지정 가능)'
    Write-Host '  - 파일             : C:\temp\targets.csv (Identity/Id/UserPrincipalName 열) 또는 .txt (한 줄에 1개)'
    Write-Host '  - 시뮬레이션 디바이스: simdevice:displayName=KIOSK-01&operatingSystem=Windows&trustType=AzureAD&isCompliant=false'
    Write-Host '  - [v1.0.4] 사용자×디바이스 결합(로그인 시뮬레이션): <사용자> | <디바이스>' -ForegroundColor Yellow
    Write-Host '      예) user01@contoso.com | simdevice:displayName=KIOSK-01&operatingSystem=Windows&isCompliant=false'
    Write-Host '      예) user01@contoso.com | device:LAPTOP-001   (디바이스 단독 분석은 사용자 조건을 평가하지 않아 적용 수가 과대 집계될 수 있음)'
    $raw = Read-Host '대상 입력'
    if (-not $raw) { return @() }
    $raw = $raw.Trim()
    $isFile = $false
    try { $isFile = (Test-Path -LiteralPath $raw.Trim('"') -PathType Leaf) } catch { $isFile = $false }
    if ($isFile) {
        $fp = $raw.Trim('"')
        if ($fp -like '*.csv') {
            $csv = @(Import-Csv -LiteralPath $fp)
            if (-not $csv.Count) { return @() }
            $col = @('Identity', 'Id', 'ObjectId', 'UserPrincipalName', 'DisplayName') | Where-Object { $csv[0].PSObject.Properties.Name -contains $_ } | Select-Object -First 1
            if (-not $col) { $col = $csv[0].PSObject.Properties.Name | Select-Object -First 1 }
            $devCol = @('Device', 'DeviceId', 'DeviceName') | Where-Object { $csv[0].PSObject.Properties.Name -contains $_ } | Select-Object -First 1
            # [v1.0.4] Device 열이 있으면 같은 행의 사용자와 결합 (사용자 | 디바이스)
            return @($csv | ForEach-Object {
                $v = [string]$_.$col
                if ($devCol -and $_.$devCol -and $v) { $v = $v + ' | ' + [string]$_.$devCol }
                $v
            } | Where-Object { $_ })
        }
        return @(Get-Content -LiteralPath $fp | Where-Object { $_.Trim() })
    }
    return @(($raw -split '[,;\r\n]+') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Invoke-CATargetAnalysis {
    param([string[]]$Inputs = @(), [string]$NameFilter = '')
    Write-Title '5. 특정 사용자/그룹/디바이스 대상 CA 분석'
    Assert-Connected
    if (-not $Inputs -or -not $Inputs.Count) { $Inputs = @(Read-TargetInputs) }
    if (-not $Inputs.Count) { Write-Log '입력이 없습니다.' 'WARN'; return }
    $script:Cache.Transitive = @{}
    $pols = @(Get-CAPolicySet -NameFilter $NameFilter)
    if (-not $pols.Count) { Write-Log '분석할 CA 정책이 없습니다.' 'WARN'; return }
    Resolve-CANames -Policies $pols
    $norms = @($pols | ForEach-Object { ConvertTo-CANormalized $_ })

    $ctxs = New-Object System.Collections.Generic.List[object]
    foreach ($tk in $Inputs) {
        try {
            $ctx = Resolve-CATarget $tk
            if ($ctx) { $ctxs.Add($ctx); Write-Log ("대상 확인: [{0}] {1}" -f $ctx.Kind, $ctx.Name) 'OK' }
            else { Write-Log "대상을 찾지 못함: $tk" 'WARN' }
        } catch { Write-Log ("대상 조회 실패({0}): {1}" -f $tk, $_.Exception.Message) 'WARN' }
    }
    if (-not $ctxs.Count) { return }
    $script:Cache.LastTargets = $ctxs.ToArray()

    $body = '<div class="note">입력한 Entra 객체 기준으로 각 CA 정책의 <b>적용/제외/미적용</b>을 판정하고(직접 지정, 그룹·중첩 그룹, 역할, 게스트, 플랫폼, 디바이스 필터), 적용되는 정책들 사이의 <b>중복 항목</b>과 <b>불필요(포함 관계) 정책</b>을 찾습니다. 비활성(Off) 정책은 판정에서 제외됩니다.</div>'
    $matrix = New-Object System.Collections.Generic.List[object]
    $summary = New-Object System.Collections.Generic.List[object]
    $active = @($norms | Where-Object { $_.State -ne 'disabled' })
    $results = @{}
    $idx = 0
    foreach ($ctx in $ctxs) {
        $idx++
        $rows = New-Object System.Collections.Generic.List[object]
        $applied = New-Object System.Collections.Generic.List[object]
        $excluded = 0
        foreach ($n in $active) {
            $res = Test-CAApplies $n $ctx
            $results["$idx|$($n.Id)"] = $res.Status
            if ($res.Status -eq 'Applies') { $applied.Add($n) }
            if ($res.Status -eq 'Excluded') { $excluded++ }
            $rows.Add([pscustomobject]@{
                SortKey = $(switch ($res.Status) { 'Applies' { 0 } 'Unknown' { 1 } 'Excluded' { 2 } default { 3 } })
                '판정' = (Get-StatusHtml $res.Status); '정책 이름' = $n.Name; '상태' = (Get-StateText $n.State); '판정 근거' = $res.Reason
                '대상 리소스' = (Get-AppsText $n); '조건' = (Get-CondText $n); '예상 결과' = $(if ($res.Applies) { Get-ExpectedOutcome $n $ctx } else { '' })
            })
        }
        $dupRows = @(Get-TargetDuplicateRows $applied.ToArray())
        $redRows = @(Get-TargetRedundantRows $applied.ToArray())
        $summary.Add([pscustomobject]@{ '유형' = $ctx.Kind; '대상' = $ctx.Name; '적용 정책' = $applied.Count; '제외 정책' = $excluded; '중복 항목' = $dupRows.Count; '불필요 정책' = $redRows.Count })

        $kindKo = @{ user = '사용자'; group = '그룹'; device = '디바이스'; signin = '사용자×디바이스(로그인 시뮬레이션)' }[$ctx.Kind]
        $body += '<h2>' + $idx + '. ' + $kindKo + ': ' + (ConvertTo-HtmlSafe $ctx.Name) + '</h2>'
        $body += '<div class="ui">ObjectId: ' + (ConvertTo-HtmlSafe $ctx.Id) + '<br>' + (ConvertTo-HtmlSafe $ctx.Detail) + '<br>' + (ConvertTo-HtmlSafe $ctx.Extra) + '</div>'
        $body += '<div class="cards">' + (New-HtmlCard $applied.Count '적용 정책' 'green') + (New-HtmlCard $excluded '제외된 정책' 'orange') + (New-HtmlCard $dupRows.Count '중복 설정 항목' 'red') + (New-HtmlCard $redRows.Count '불필요(포함 관계) 정책' 'red') + '</div>'
        $body += '<h3>이 대상에 중복 설정된 CA 항목</h3>' + (New-HtmlTable -Rows $dupRows -Columns @('중복 항목', '정책 수', '정책 (리소스 / 조건)'))
        $body += '<h3>이 대상 기준 불필요(포함 관계) 정책</h3>' + (New-HtmlTable -Rows $redRows -Columns @('불필요(포함되는) 정책', '기준(포함하는) 정책', '근거'))
        $body += '<h3>정책별 적용 판정</h3>' + (New-HtmlTable -Rows @($rows | Sort-Object SortKey, '정책 이름') -Columns @('판정', '정책 이름', '상태', '판정 근거', '대상 리소스', '조건', '예상 결과') -RawColumns @('판정') -Filter)
    }

    # 다중 대상 매트릭스
    if ($ctxs.Count -gt 1) {
        $cols = @('정책 이름')
        for ($i = 1; $i -le $ctxs.Count; $i++) { $cols += ('[{0}] {1}' -f $i, $ctxs[$i - 1].Name) }
        foreach ($n in $active) {
            $o = [ordered]@{ '정책 이름' = $n.Name }
            for ($i = 1; $i -le $ctxs.Count; $i++) {
                $st = $results["$i|$($n.Id)"]
                $o[$cols[$i]] = $(switch ($st) { 'Applies' { '<span class="ok">✔</span>' } 'Excluded' { '<span class="unk">⊘</span>' } 'Unknown' { '<span class="unk">?</span>' } default { '<span class="muted">·</span>' } })
            }
            $matrix.Add([pscustomobject]$o)
        }
        $body = '<h2>대상 × 정책 매트릭스</h2><div class="note">✔ 적용 / ⊘ 제외 / ? 확인 필요 / · 미적용 — 여러 대상에 공통으로 ✔인 정책이 많을수록 페르소나 단위 통합 여지가 큽니다.</div>' +
                (New-HtmlTable -Rows $matrix.ToArray() -Columns $cols -RawColumns $cols[1..($cols.Count - 1)] -Filter) + $body
    }
    $body = '<h2>요약</h2>' + (New-HtmlTable -Rows $summary.ToArray() -Columns @('유형', '대상', '적용 정책', '제외 정책', '중복 항목', '불필요 정책')) + $body
    if ($NameFilter) { $body = '<div class="note">정책 이름 필터: <b>' + (ConvertTo-HtmlSafe $NameFilter) + '*</b></div>' + $body }
    if (@($ctxs | Where-Object { $_.Kind -eq 'device' }).Count) {
        $body += '<div class="note"><b>디바이스 단독 분석 주의</b>: 사용자 조건을 평가하지 않으므로(등록 소유자가 없을 때) 사용자/그룹 범위 정책도 "적용"으로 집계되어 적용·불필요 수가 커질 수 있습니다. 정확한 결과는 <b>사용자 | 디바이스</b> 결합 입력(로그인 시뮬레이션)을 사용하세요.</div>'
    }
    $body += '<div class="note"><b>참고</b>: 디렉터리 역할은 활성 할당 기준(PIM 적격 역할 미포함), 동적 그룹은 현재 멤버십 기준입니다. 디바이스 필터는 주요 연산자(-eq/-ne/-startsWith/-endsWith/-contains/-in 등)를 자동 평가하며, 해석 불가 시 "확인 필요"로 표시합니다. 실제 로그인 결과는 What If 도구로 교차 확인하세요.</div>'
    $body += Get-UIPathsHtml

    $html = New-HtmlPage -Title 'Conditional Access 대상별(사용자/그룹/디바이스) 중복 분석 리포트' -Body $body
    [void](Save-HtmlReport 'CA_TargetAnalysis' $html)
    $summary | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
    Set-StepDone 'Target' ("대상 {0}개" -f $ctxs.Count)
}
#endregion

#region ===== 12. [요청 3] 최적 CA 정책 제안 (1 + 2 종합) ==========================================
# Graph POST에 바로 쓸 수 있는 본문으로 정리 (읽기 전용 속성 제거)
function Get-CleanPolicyBody($Raw) {
    $b = ConvertTo-HashtableDeep $Raw
    foreach ($k in @('id', 'createdDateTime', 'modifiedDateTime', 'templateId', 'deletedDateTime', 'partialEnablementStrategy')) { if ($b.Contains($k)) { $b.Remove($k) } }
    $b = Remove-EmptyDeep $b
    if ($b.Contains('grantControls') -and $b['grantControls'] -and $b['grantControls'].Contains('authenticationStrength') -and $b['grantControls']['authenticationStrength']) {
        $b['grantControls']['authenticationStrength'] = [ordered]@{ id = [string]$b['grantControls']['authenticationStrength']['id'] }
    }
    return $b
}

function New-Action([string]$Action, [string]$Reason, [string[]]$Targets, [string]$Result, [string]$Desc) {
    [pscustomobject]@{ '조치' = $Action; '사유' = $script:FindingLabel[$Reason]; '대상 정책' = (($Targets | ForEach-Object { '• ' + $_ }) -join "`n"); '결과/기준 정책' = $Result; '설명' = $Desc }
}

function Get-IntendedState([object[]]$Members) {
    $max = (@($Members | ForEach-Object { $_.Norm.StateRank }) | Measure-Object -Maximum).Maximum
    switch ($max) { 3 { return 'enabled' } 2 { return 'enabledForReportingButNotEnforced' } default { return 'disabled' } }
}

function Get-ShortName([string]$Text) {
    $t = $Text -replace '\s*\(.*$', ''
    $t = $t -replace ('^' + [regex]::Escape($script:DemoPrefix) + '-'), ''
    return $t
}

function Get-ProposalName($N, [string]$PropId) {
    if ($N.UsersInc -contains 'All') { $scope = 'AllUsers' }
    else {
        $names = @()
        $names += @($N.GroupsInc | ForEach-Object { Get-ShortName (Get-Name $_) })
        $names += @($N.RolesInc | ForEach-Object { Get-ShortName (Get-Name $_) })
        $names += @($N.UsersInc | ForEach-Object { Get-ShortName (Get-Name $_) })
        if ($N.GuestInc) { $names += 'Guests' }
        if ($names.Count -gt 3) { $scope = (($names[0..2]) -join '+') + ('+{0}more' -f ($names.Count - 3)) } else { $scope = $names -join '+' }
    }
    if ($N.UserActions) { $apps = 'UserAction' } elseif ($N.AppsInc -contains 'All') { $apps = 'AllApps' }
    else {
        $an = @($N.AppsInc | ForEach-Object { Get-ShortName (Get-Name $_) })
        if ($an.Count -gt 2) { $apps = (($an[0..1]) -join '+') + ('+{0}more' -f ($an.Count - 2)) } else { $apps = $an -join '+' }
    }
    $ctl = @($N.Grant | ForEach-Object { Get-TokenText $_ -Short })
    if ($N.ClientApps -notcontains 'all') { $ctl = @('LegacyAuth') + $ctl }
    if ($N.Session) { $ctl += 'Session' }
    if (-not $ctl.Count) { $ctl = @('NoControl') }
    $name = ('{0}-{1} - {2} - {3} - {4}' -f $script:PropPrefix, $PropId, $scope, $apps, ($ctl -join '+'))
    if ($name.Length -gt 250) { $name = $name.Substring(0, 250) }
    return $name
}

function Remove-Work([string]$Key) {
    for ($i = $script:Work.Count - 1; $i -ge 0; $i--) { if ($script:Work[$i].Key -eq $Key) { $script:Work.RemoveAt($i) } }
}

function Add-MergedWork($Body, [object[]]$Members, [string]$Reason, [string]$Desc, $Actions) {
    $script:PropSeq++
    $propId = 'P{0:000}' -f $script:PropSeq
    $norm = ConvertTo-CANormalized $Body -IdOverride ('NEW-' + $propId)
    $name = Get-ProposalName $norm $propId
    $Body['displayName'] = $name
    $norm = ConvertTo-CANormalized $Body -IdOverride ('NEW-' + $propId)
    $origins = @(); $originIds = @()
    foreach ($m in $Members) { $origins += $m.Origin; $originIds += $m.OriginIds; Remove-Work $m.Key }
    [void]$script:Work.Add([pscustomobject]@{ Key = ('NEW-' + $propId); Body = $Body; Norm = $norm; Origin = @($origins | Sort-Object -Unique); OriginIds = @($originIds | Sort-Object -Unique); IsNew = $true; ProposalId = $propId; Reason = $Reason })
    $Actions.Add((New-Action 'MERGE' $Reason @($Members | ForEach-Object { $_.Norm.Name }) $name $Desc))
}

function New-CAOptimizationProposal {
    param([string]$NameFilter = '')
    Write-Title '6. 최적 CA 정책 제안 (중복 분석 + 대상 분석 종합)'
    Assert-Connected
    $script:Cache.Transitive = @{}; $script:Cache.Precise = @{}
    $pols = @(Get-CAPolicySet -NameFilter $NameFilter)
    if (-not $pols.Count) { Write-Log '분석할 CA 정책이 없습니다.' 'WARN'; return }
    Resolve-CANames -Policies $pols
    $all = @($pols | ForEach-Object { ConvertTo-CANormalized $_ })
    $disabled = @($all | Where-Object { $_.State -eq 'disabled' })
    $active = @($all | Where-Object { $_.State -ne 'disabled' })

    $script:Work = New-Object System.Collections.ArrayList
    $script:PropSeq = 0
    foreach ($n in $active) { [void]$script:Work.Add([pscustomobject]@{ Key = $n.Id; Body = (Get-CleanPolicyBody $n.Raw); Norm = $n; Origin = @($n.Name); OriginIds = @($n.Id); IsNew = $false; ProposalId = ''; Reason = '' }) }
    $actions = New-Object System.Collections.Generic.List[object]

    for ($round = 1; $round -le 6; $round++) {
        $changed = $false
        Write-Log ("최적화 라운드 {0} (현재 {1}개 정책)" -f $round, $script:Work.Count) 'STEP'

        # (1) 완전 중복 제거
        foreach ($grp in @($script:Work | Group-Object -Property { $_.Norm.FullKey } | Where-Object { $_.Count -gt 1 })) {
            $m = @($grp.Group | Sort-Object -Property @{ Expression = { $_.Norm.StateRank }; Descending = $true }, @{ Expression = { [int](-not $_.IsNew) }; Descending = $true }, @{ Expression = { $_.Norm.Created } })
            $keep = $m[0]
            foreach ($x in $m[1..($m.Count - 1)]) {
                Remove-Work $x.Key
                $actions.Add((New-Action 'DELETE' 'EXACT_DUPLICATE' @($x.Norm.Name) $keep.Norm.Name ("'{0}'와(과) 100% 동일" -f $keep.Norm.Name)))
                $changed = $true
            }
        }

        # (2) 포함 관계(불필요) 제거 — 하나씩 제거 후 재평가(서로를 근거로 둘 다 지우는 오류 방지)
        $loop = $true
        while ($loop) {
            $loop = $false
            foreach ($a in @($script:Work)) {
                foreach ($b in @($script:Work)) {
                    if ($a.Key -eq $b.Key) { continue }
                    if (Test-CACovers -B $b.Norm -A $a.Norm) {
                        Remove-Work $a.Key
                        $actions.Add((New-Action 'DELETE' 'REDUNDANT' @($a.Norm.Name) $b.Norm.Name (("'{0}'이(가) 모든 적용 범위에서 같거나 더 강한 제어를 이미 적용" -f $b.Norm.Name) + (Get-PreciseNote $b.Norm $a.Norm))))
                        $changed = $true; $loop = $true; break
                    }
                }
                if ($loop) { break }
            }
        }

        # (3) 제어 통합: 대상/리소스/조건 동일, 제어만 다름 → AND 단일 정책
        foreach ($grp in @($script:Work | Where-Object { -not $_.Norm.IsBlock -and $_.Norm.Grant.Count -gt 0 } | Group-Object -Property { $_.Norm.ScopeKey + '##' + $_.Norm.TargetKey + '##' + $_.Norm.CondKey } | Where-Object { $_.Count -gt 1 })) {
            $m = @($grp.Group)
            if (@($m | ForEach-Object { $_.Norm.ControlKey } | Sort-Object -Unique).Count -lt 2) { continue }
            if (@($m | Where-Object { $_.Norm.GrantOp -eq 'OR' }).Count) { continue }
            $sess = @($m | Where-Object { $_.Norm.Session } | ForEach-Object { $_.Norm.Session } | Sort-Object -Unique)
            if ($sess.Count -gt 1) { continue }
            $as = @($m | Where-Object { $_.Norm.AuthStrength } | ForEach-Object { $_.Norm.AuthStrength } | Sort-Object -Unique)
            if ($as.Count -gt 1) { continue }
            $builtIns = @($m | ForEach-Object { @($_.Body['grantControls']['builtInControls']) } | Where-Object { $_ } | Sort-Object -Unique)
            $tou = @($m | ForEach-Object { @($_.Body['grantControls']['termsOfUse']) } | Where-Object { $_ } | Sort-Object -Unique)
            if ($as.Count -eq 1 -and $builtIns -contains 'mfa') { $builtIns = @($builtIns | Where-Object { $_ -ne 'mfa' }) }   # 인증 강도와 MFA는 동시 지정 불가 → 인증 강도가 MFA 포함
            $b = ConvertTo-HashtableDeep $m[0].Body
            $b['state'] = Get-IntendedState $m
            $gc = [ordered]@{ operator = 'AND'; builtInControls = @($builtIns) }
            if ($as.Count -eq 1) { $gc['authenticationStrength'] = [ordered]@{ id = $as[0] } }
            if ($tou.Count) { $gc['termsOfUse'] = @($tou) }
            $b['grantControls'] = $gc
            $sm = @($m | Where-Object { $_.Norm.Session } | Select-Object -First 1)
            if ($sm.Count) { $b['sessionControls'] = ConvertTo-HashtableDeep $sm[0].Body['sessionControls'] } elseif ($b.Contains('sessionControls')) { $b.Remove('sessionControls') }
            Add-MergedWork $b $m 'GRANT_MERGE' ('부여 제어 통합: ' + ((@($m) | ForEach-Object { Get-GrantText $_.Norm }) -join ' + ') + ' → AND') $actions
            $changed = $true
        }

        # (4) 대상 통합: 리소스/조건/제어/제외 동일, 포함 대상만 다름 → 포함 대상 합집합
        foreach ($grp in @($script:Work | Where-Object { $_.Norm.SPInc.Count -eq 0 } | Group-Object -Property { $_.Norm.TargetKey + '##' + $_.Norm.CondKey + '##' + $_.Norm.ControlKey + '##' + $_.Norm.ScopeExcKey + '##' + $_.Norm.GuestInc } | Where-Object { $_.Count -gt 1 })) {
            $m = @($grp.Group)
            if (@($m | ForEach-Object { $_.Norm.ScopeIncKey } | Sort-Object -Unique).Count -lt 2) { continue }
            $users = @($m | ForEach-Object { $_.Norm.UsersInc } | Where-Object { $_ } | Sort-Object -Unique)
            $groups = @($m | ForEach-Object { $_.Norm.GroupsInc } | Where-Object { $_ } | Sort-Object -Unique)
            $roles = @($m | ForEach-Object { $_.Norm.RolesInc } | Where-Object { $_ } | Sort-Object -Unique)
            if ($users -contains 'All') { $users = @('All'); $groups = @(); $roles = @() }
            $b = ConvertTo-HashtableDeep $m[0].Body
            $b['state'] = Get-IntendedState $m
            $uo = $b['conditions']['users']
            if ($users.Count) { $uo['includeUsers'] = @($users) } else { $uo['includeUsers'] = @() }
            if ($groups.Count) { $uo['includeGroups'] = @($groups) } elseif ($uo.Contains('includeGroups')) { $uo['includeGroups'] = @() }
            if ($roles.Count) { $uo['includeRoles'] = @($roles) } elseif ($uo.Contains('includeRoles')) { $uo['includeRoles'] = @() }
            Add-MergedWork $b $m 'SCOPE_MERGE' ('포함 대상 합집합: ' + (Format-IdList ($users + $groups + $roles))) $actions
            $changed = $true
        }

        # (5) 리소스 통합: 대상/조건/제어 동일, 앱만 다름 → 앱 합집합
        foreach ($grp in @($script:Work | Where-Object { -not $_.Norm.UserActions -and -not $_.Norm.AuthCtx -and -not $_.Norm.AppFilter -and $_.Norm.AppsInc -notcontains 'All' } | Group-Object -Property { $_.Norm.ScopeKey + '##' + $_.Norm.CondKey + '##' + $_.Norm.ControlKey + '##' + (J $_.Norm.AppsExc) } | Where-Object { $_.Count -gt 1 })) {
            $m = @($grp.Group)
            if (@($m | ForEach-Object { $_.Norm.TargetKey } | Sort-Object -Unique).Count -lt 2) { continue }
            $apps = @($m | ForEach-Object { $_.Norm.AppsInc } | Where-Object { $_ } | Sort-Object -Unique)
            $b = ConvertTo-HashtableDeep $m[0].Body
            $b['state'] = Get-IntendedState $m
            $b['conditions']['applications']['includeApplications'] = @($apps)
            Add-MergedWork $b $m 'APP_MERGE' ('대상 리소스 합집합: ' + (Format-IdList $apps)) $actions
            $changed = $true
        }

        if (-not $changed) { break }
    }

    $final = @($script:Work)
    $finalKeys = @($final | ForEach-Object { $_.Key })
    $deleted = @($active | Where-Object { $finalKeys -notcontains $_.Id })
    $newOnes = @($final | Where-Object { $_.IsNew })
    $before = $active.Count; $after = $final.Count
    $reduction = if ($before) { [Math]::Round((($before - $after) / $before) * 100, 1) } else { 0 }

    # ---- 대상 분석(메뉴 5) 결과와 교차 검증: 대상별 Before/After 적용 정책 수와 제어 보존 여부 ----
    $crossRows = New-Object System.Collections.Generic.List[object]
    if ($script:Cache.LastTargets) {
        foreach ($ctx in @($script:Cache.LastTargets)) {
            $bApplied = @($active | Where-Object { (Test-CAApplies $_ $ctx).Status -eq 'Applies' })
            $aApplied = @($final | ForEach-Object { $_.Norm } | Where-Object { (Test-CAApplies $_ $ctx).Status -eq 'Applies' })
            $bTok = @($bApplied | ForEach-Object { $_.Grant } | Sort-Object -Unique)
            $aTok = @($aApplied | ForEach-Object { $_.Grant } | Sort-Object -Unique)
            $lost = @($bTok | Where-Object { $aTok -notcontains $_ -and -not ($_ -eq 'mfa' -and @($aTok | Where-Object { $_ -like 'authStrength:*' }).Count) })
            $crossRows.Add([pscustomobject]@{
                '대상' = ('[' + $ctx.Kind + '] ' + $ctx.Name); 'Before 적용 정책' = $bApplied.Count; 'After 적용 정책' = $aApplied.Count
                'Before 제어' = ((@($bTok) | ForEach-Object { Get-TokenText $_ }) -join ', '); 'After 제어' = ((@($aTok) | ForEach-Object { Get-TokenText $_ }) -join ', ')
                '보안 수준' = $(if ($lost.Count) { '<span class="no">✖ 누락: ' + (ConvertTo-HtmlSafe ((@($lost) | ForEach-Object { Get-TokenText $_ }) -join ', ')) + '</span>' } else { '<span class="ok">✔ 유지</span>' })
            })
        }
    }

    # ---- [v1.0.3] 대상 기준 정리 후보 (수동 검토): 메뉴 5 대상에서만 불필요로 확인된 정책 ----
    #  전체 기준(모든 사용자)으로는 삭제할 수 없지만, 분석한 대상에게는 불필요한 정책 → 근거와 함께 검토 목록으로 제시
    $reviewRows = New-Object System.Collections.Generic.List[object]
    if ($script:Cache.LastTargets) {
        $deletedNames = @($deleted | ForEach-Object { $_.Name })
        $seen = @{}
        foreach ($ctx in @($script:Cache.LastTargets)) {
            $bApplied = @($active | Where-Object { (Test-CAApplies $_ $ctx).Status -eq 'Applies' })
            foreach ($r in @(Get-TargetRedundantRows $bApplied)) {
                $cand = [string]$r.'불필요(포함되는) 정책'
                $k = $cand + '|' + $ctx.Id
                if ($seen.ContainsKey($k)) { continue }; $seen[$k] = $true
                $inDel = $deletedNames -contains $cand
                $reviewRows.Add([pscustomobject]@{
                    '검토 후보 정책' = $cand; '근거 대상' = ('[' + $ctx.Kind + '] ' + $ctx.Name); '기준(포함하는) 정책' = $r.'기준(포함하는) 정책'; '근거' = $r.'근거'
                    '전체 기준 판정' = $(if ($inDel) { '<span class="ok">✔ 제안에 반영(삭제 대상)</span>' } else { '<span class="no">수동 검토 필요</span> — 다른 적용 대상까지 확인 후 결정' })
                    '_InDel' = $inDel
                })
            }
        }
    }
    $reviewOpen = @($reviewRows | Where-Object { -not $_._InDel } | ForEach-Object { $_.'검토 후보 정책' } | Sort-Object -Unique)

    # ---- JSON 산출물 (Graph POST용 본문 포함) ----
    $jsonObj = [ordered]@{
        generated = (Get-Date).ToString('s'); tool = "CA Optimizer v$($script:Version)"; tenantId = $script:State.TenantId; nameFilter = $NameFilter
        summary = [ordered]@{ activeBefore = $before; activeAfter = $after; reductionPercent = $reduction; deleteCount = $deleted.Count; newMergedCount = $newOnes.Count; disabledReview = $disabled.Count }
        deletePolicies = @($deleted | ForEach-Object { [ordered]@{ id = $_.Id; displayName = $_.Name } })
        disabledPoliciesToReview = @($disabled | ForEach-Object { [ordered]@{ id = $_.Id; displayName = $_.Name } })
        newPolicies = @($newOnes | ForEach-Object { [ordered]@{ proposalId = $_.ProposalId; displayName = $_.Norm.Name; reason = $_.Reason; mergedFrom = @($_.Origin); recommendedState = $_.Body['state']; body = $_.Body } })
        keepPolicies = @($final | Where-Object { -not $_.IsNew } | ForEach-Object { [ordered]@{ id = $_.Key; displayName = $_.Norm.Name } })
        manualReviewCandidates = @($reviewRows | ForEach-Object { [ordered]@{ policy = $_.'검토 후보 정책'; target = $_.'근거 대상'; coveredBy = $_.'기준(포함하는) 정책'; inProposal = [bool]$_._InDel } })
    }
    Initialize-WorkFolder
    $jsonPath = Join-Path $script:ReportDir ('CA_OptimizationProposal_{0}.json' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
    [System.IO.File]::WriteAllText($jsonPath, ($jsonObj | ConvertTo-Json -Depth 40), (New-Object System.Text.UTF8Encoding($false)))
    $script:State['LastProposalJson'] = $jsonPath

    # ---- HTML ----
    $finalRows = foreach ($w in ($final | Sort-Object -Property @{ Expression = { [int]$_.IsNew }; Descending = $true }, @{ Expression = { $_.Norm.Name } })) {
        [pscustomobject]@{
            '구분' = $(if ($w.IsNew) { '<span class="sev Medium">신규(병합)</span>' } else { '<span class="sev Info">기존 유지</span>' })
            '정책 이름' = $w.Norm.Name; '권장 상태' = (Get-StateText ([string]$w.Body['state']))
            '사용자/그룹/역할' = (Get-UsersText $w.Norm); '대상 리소스' = (Get-AppsText $w.Norm); '조건' = (Get-CondText $w.Norm); '제어(부여/세션)' = (Get-ControlText $w.Norm)
            '원본 정책' = $(if ($w.IsNew) { (($w.Origin | ForEach-Object { '• ' + $_ }) -join "`n") } else { '' })
        }
    }
    $baseline = @(Get-CABaselineRows $active)
    $gaps = @($baseline | Where-Object { $_.Level -eq 'None' })
    $partials = @($baseline | Where-Object { $_.Level -eq 'Partial' })

    $body = '<div class="cards">' + (New-HtmlCard $before '현재 활성 정책(On+Report-only)') + (New-HtmlCard $after '최적화 후 정책' 'green') +
            (New-HtmlCard ("{0}%" -f $reduction) '정책 수 감소율' 'green') + (New-HtmlCard $deleted.Count '삭제/대체 대상' 'red') +
            (New-HtmlCard $newOnes.Count '신규(병합) 정책' 'orange') + (New-HtmlCard $disabled.Count '비활성 정책(검토 후 삭제)') + (New-HtmlCard $reviewOpen.Count '수동 검토 후보(대상 기준)' 'orange') + '</div>'
    if ($NameFilter) { $body += '<div class="note">정책 이름 필터: <b>' + (ConvertTo-HtmlSafe $NameFilter) + '*</b></div>' }
    $body += '<h2>1. 최적화 조치 목록 (적용 순서)</h2>' + (New-HtmlTable -Rows $actions.ToArray() -Columns @('조치', '사유', '대상 정책', '결과/기준 정책', '설명') -Filter)
    $body += '<h2>2. 최적화 후 CA 정책 세트 (제안)</h2>' + (New-HtmlTable -Rows @($finalRows) -Columns @('구분', '정책 이름', '권장 상태', '사용자/그룹/역할', '대상 리소스', '조건', '제어(부여/세션)', '원본 정책') -RawColumns @('구분') -Filter)
    $body += '<h2>3. 대상별 교차 검증 (메뉴 5 결과 반영)</h2>'
    if ($crossRows.Count) {
        $body += '<div class="note">메뉴 5에서 분석한 대상에 대해 최적화 전/후 적용 정책 수와 부여 제어를 비교합니다. "✔ 유지"는 최적화 후에도 같은 보안 제어가 그대로 적용됨을 의미합니다.</div>' +
                 (New-HtmlTable -Rows $crossRows.ToArray() -Columns @('대상', 'Before 적용 정책', 'After 적용 정책', 'Before 제어', 'After 제어', '보안 수준') -RawColumns @('보안 수준'))
    } else { $body += '<p class="muted">메뉴 5(대상 분석)를 먼저 실행하면 대상별 Before/After 검증이 이 섹션에 포함됩니다.</p>' }
    $body += '<h3>3-1. 대상 기준 정리 후보 (수동 검토) — 요청 1+2 종합</h3>'
    if ($reviewRows.Count) {
        $body += '<div class="note">메뉴 5에서 분석한 대상에게는 다른 정책이 이미 같거나 더 강한 제어를 적용하므로 <b>불필요한 정책</b>입니다. ' +
                 '"수동 검토 필요"는 전체 사용자 기준으로는 자동 삭제를 제안하지 않은 정책이므로, 해당 정책의 다른 적용 대상까지 확인한 후 정리하세요.</div>' +
                 (New-HtmlTable -Rows @($reviewRows | Sort-Object '검토 후보 정책') -Columns @('검토 후보 정책', '근거 대상', '기준(포함하는) 정책', '근거', '전체 기준 판정') -RawColumns @('전체 기준 판정') -Filter)
    } elseif ($script:Cache.LastTargets) { $body += '<p class="muted">분석한 대상 기준으로 추가 정리 후보가 없습니다.</p>' }
    else { $body += '<p class="muted">메뉴 5(대상 분석)를 먼저 실행하면 대상 기준 정리 후보가 이 섹션에 포함됩니다.</p>' }
    $body += '<h2>4. 신규(병합) 정책 JSON (Graph POST 본문)</h2>'
    if ($newOnes.Count) { foreach ($w in $newOnes) { $body += '<details><summary>' + (ConvertTo-HtmlSafe $w.Norm.Name) + '</summary><pre>' + (ConvertTo-HtmlSafe ($w.Body | ConvertTo-Json -Depth 30)) + '</pre></details>' } }
    else { $body += '<p class="muted">병합으로 새로 만들 정책이 없습니다(삭제만으로 최적화 가능).</p>' }
    $body += '<h2>5. 추가 권고</h2><ul>'
    if ($gaps.Count) { $body += '<li><b>Zero Trust 기준선 미충족</b>: ' + (ConvertTo-HtmlSafe ((@($gaps) | ForEach-Object { $_.'기준(Zero Trust 권장)' }) -join ', ')) + ' → Microsoft 권장 템플릿(Conditional Access &gt; Create new policy from templates) 검토</li>' }
    if ($partials.Count) { $body += '<li><b>Zero Trust 기준선 부분 충족</b>: ' + (ConvertTo-HtmlSafe ((@($partials) | ForEach-Object { $_.'기준(Zero Trust 권장)' }) -join ', ')) + ' → 일부 그룹만 대상이거나 Report-only 상태입니다. 모든 사용자(긴급 계정 제외) 대상으로 확대 후 Report-only 검증 → 사용(On) 전환 검토</li>' }
    $body += '<li><b>명명 규칙(페르소나 기반)</b>: CA###-[페르소나]-[대상 리소스]-[제어]-[조건] 예) CA001-Global-AllApps-BlockLegacyAuth, CA100-Admins-AllApps-PhishingResistantMFA</li>'
    $body += '<li><b>긴급 액세스 계정</b>: 모든 정책에서 전용 그룹으로 일관되게 제외 (개별 사용자 제외 남발은 중복 항목의 주요 원인)</li>'
    $body += '<li><b>그룹 기반 대상 지정</b>: 개별 사용자 직접 지정 대신 그룹(필요 시 중첩) 사용 → 정책 수 증가 억제</li>'
    if ($disabled.Count) { $body += '<li><b>비활성 정책 ' + $disabled.Count + '개</b>: 스냅샷 백업 후 삭제 검토 (' + (ConvertTo-HtmlSafe ((@($disabled) | ForEach-Object { $_.Name }) -join ', ')) + ')</li>' }
    $body += '</ul>'
    if (-not $newOnes.Count) { $body += '<div class="note">신규(병합) 정책이 없으므로 <b>메뉴 7(Report-only 배포)은 실행할 필요가 없습니다.</b> 삭제 대상/수동 검토 후보는 아래 절차에 따라 포털에서 Report-only 전환 → 모니터링 → 삭제 순으로 정리하세요.</div>' }
    $body += '<h2>6. 안전한 전환 절차 (권장)</h2><ol><li>메뉴 3으로 현재 정책 스냅샷 백업</li><li>메뉴 7로 신규(병합) 정책을 <b>Report-only</b>로 배포</li><li>7~14일간 Sign-in logs의 Report-only 결과와 "Conditional Access insights and reporting" 통합 문서로 기존 정책과 결과 비교</li><li>What If 도구로 대표 사용자/디바이스 시나리오 검증</li><li>신규 정책 사용(On) → 대체되는 기존 정책을 Report-only/사용 안 함으로 전환</li><li>1~2주 모니터링 후 기존 정책 삭제 (긴급 계정 로그인 테스트 포함)</li></ol>'
    $body += '<div class="note">이 제안은 구성 데이터에 대한 정적 분석입니다. 병합은 "여러 정책 동시 적용 = AND" 원칙에 따라 의미가 동일하도록 설계되었으나, 변경 관리 절차(승인/공지/롤백 계획)를 반드시 거치세요.</div>'
    $body += Get-UIPathsHtml

    $html = New-HtmlPage -Title 'Conditional Access 최적화 제안 리포트' -Body $body
    [void](Save-HtmlReport 'CA_OptimizationProposal' $html)
    Write-Log "제안 JSON 저장: $jsonPath" 'OK'
    Write-Host ''
    Write-Host ("  현재 활성 정책 {0}개 → 제안 {1}개 (감소율 {2}%) | 삭제/대체 {3}개, 신규(병합) {4}개" -f $before, $after, $reduction, $deleted.Count, $newOnes.Count) -ForegroundColor Green
    if ($reviewOpen.Count) { Write-Host ("  대상 기준 수동 검토 후보 {0}개: {1}" -f $reviewOpen.Count, ($reviewOpen -join ', ')) -ForegroundColor Yellow }
    if (-not $newOnes.Count) { Write-Host '  신규(병합) 정책 없음 → 메뉴 7(배포)은 실행할 필요 없음' -ForegroundColor DarkGray }
    Set-StepDone 'Proposal' ("{0}→{1} ({2}%)" -f $before, $after, $reduction)
}

# 제안 정책을 Report-only로 배포 (비교 검증용, 실제 적용 없음)
function Publish-CAProposal {
    Write-Title '7. 제안 정책 Report-only 배포'
    Assert-Connected -NeedWrite
    $path = $script:State.LastProposalJson
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { $path = (Read-Host '제안 JSON 경로').Trim('"') }
    if (-not (Test-Path -LiteralPath $path)) { Write-Log '제안 JSON이 없습니다. 메뉴 6을 먼저 실행하세요.' 'WARN'; return }
    $j = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    $news = @($j.newPolicies | Where-Object { $null -ne $_ })
    if (-not $news.Count) { Write-Log '배포할 신규(병합) 정책이 없습니다.' 'WARN'; return }
    $news | ForEach-Object { Write-Host ('  - ' + $_.displayName) }
    Write-Host '모든 정책은 Report-only로 생성되며 사용자 로그인에 영향을 주지 않습니다.' -ForegroundColor Yellow
    if (-not (Confirm-Action ("{0}개 정책을 Report-only로 생성합니다." -f $news.Count))) { Write-Log '취소됨' 'WARN'; return }
    $existing = @(Get-CAPolicies -Refresh | ForEach-Object { $_.displayName })
    foreach ($np in $news) {
        $body = ConvertTo-HashtableDeep $np.body
        $body['state'] = 'enabledForReportingButNotEnforced'
        if ($existing -contains $body['displayName']) { Write-Log ("이미 존재 → 건너뜀: {0}" -f $body['displayName']) 'WARN'; continue }
        try {
            $r = Invoke-CAGraph -Method POST -Uri 'v1.0/identity/conditionalAccess/policies' -Body $body -RetryBadRequest -MaxRetry 2
            Add-StateItem 'Proposed' '' ([ordered]@{ Id = [string]$r.id; Name = [string]$r.displayName; Created = (Get-Date).ToString('s') })
            Write-Log ("생성(Report-only): {0}" -f $r.displayName) 'OK'
        } catch { Write-Log ("생성 실패: {0} - {1}" -f $body['displayName'], $_.Exception.Message) 'ERROR' }
    }
    Set-StepDone 'Deploy' ("{0}개 Report-only" -f @($script:State.Proposed).Count)
    Write-Log 'UI 확인: Conditional Access > Policies (상태 = Report-only), Sign-in logs > 항목 > Report-only 탭' 'INFO'
}
#endregion

#region ===== 13. 스냅샷 백업 ======================================================================
function Backup-CASnapshot {
    Write-Title '3. CA 정책 스냅샷 백업'
    Assert-Connected
    Initialize-WorkFolder
    $pols = @(Get-CAPolicies -Refresh)
    $dir = Join-Path $script:SnapshotDir (Get-Date -Format 'yyyyMMdd_HHmmss')
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $invalid = [System.IO.Path]::GetInvalidFileNameChars()
    foreach ($p in $pols) {
        $safe = -join (([string]$p.displayName).ToCharArray() | ForEach-Object { if ($invalid -contains $_) { '_' } else { $_ } })
        if ($safe.Length -gt 80) { $safe = $safe.Substring(0, 80) }
        $file = Join-Path $dir ('{0}_{1}.json' -f $safe, ([string]$p.id).Substring(0, 8))
        $p | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $file -Encoding UTF8
    }
    ConvertTo-Json -InputObject @($pols) -Depth 30 | Set-Content -LiteralPath (Join-Path $dir '_AllPolicies.json') -Encoding UTF8
    try { ConvertTo-Json -InputObject @(Invoke-CAGraph -Uri 'v1.0/identity/conditionalAccess/namedLocations' -All) -Depth 20 | Set-Content -LiteralPath (Join-Path $dir '_NamedLocations.json') -Encoding UTF8 } catch { }
    try { ConvertTo-Json -InputObject @(Invoke-CAGraph -Uri 'v1.0/policies/authenticationStrengthPolicies' -All) -Depth 20 | Set-Content -LiteralPath (Join-Path $dir '_AuthStrengths.json') -Encoding UTF8 } catch { }
    $script:State['LastSnapshot'] = $dir
    Write-Log ("스냅샷 저장: {0} (정책 {1}개)" -f $dir, $pols.Count) 'OK'
    Set-StepDone 'Snapshot' ("{0}개" -f $pols.Count)
    if ($script:IsWin -and -not $NoAutoOpen) { try { Invoke-Item -LiteralPath $dir } catch { } }
}
#endregion

#region ===== 14. 고객 데모 (샘플 사용자/중첩 그룹/중복 CA 생성 → 분석 → 최적안) =====================
<#
  데모 구성 (모든 CA는 Report-only, 사용자는 계정 사용 안 함 → 운영 영향 없음)
    사용자 : User01(Sales), User02(Sales), User03(Finance), User04(직접 AllStaff)
    그룹   : Sales{User01,User02}, Finance{User03}, AllStaff{Sales, Finance, User04}  ← 중첩 그룹
    CA     : 01 MFA-Sales-AllApps            02 MFA-Sales-AllApps(Copy)   → 완전 중복
             03 MFA-User01-Office365                                     → 01/08에 포함(User01∈Sales∈AllStaff)
             04 MFA-Finance-AllApps                                      → 08에 포함(중첩 그룹)
             05 CompliantDevice-Sales-AllApps                            → 01과 제어 통합 후보
             06 BlockLegacy-Sales / 07 BlockLegacy-Finance               → 대상 통합 후보
             08 MFA-AllStaff(Nested)-AllApps                             → 01/02/03/04를 모두 포함
             09 SignInFrequency4h-Sales-Office365                        → 세션 제어(유지)
             10 BlockKioskDevices-AllStaff (device filter)               → 디바이스(시뮬레이션) 분석용
#>
function Get-DemoDomain {
    $o = @((Invoke-CAGraph -Uri 'v1.0/organization?$select=verifiedDomains').value)[0]
    # 페더레이션 도메인에서는 클라우드 사용자 생성이 실패하므로 *.onmicrosoft.com(초기 도메인) 사용
    $d = @($o.verifiedDomains | Where-Object { $_.isInitial }) | Select-Object -First 1
    if (-not $d) { $d = @($o.verifiedDomains | Where-Object { $_.isDefault }) | Select-Object -First 1 }
    return [string]$d.name
}

function New-RandomPassword {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#%^*-_'.ToCharArray()
    return ('Aa1!' + (-join (1..20 | ForEach-Object { $chars | Get-Random })))
}

function Get-DemoId([string]$Kind, [string]$Key) {
    $it = @($script:State.Demo[$Kind] | Where-Object { $_.Key -eq $Key }) | Select-Object -First 1
    if ($it) { return [string]$it.Id }
    return ''
}

function New-CADemoObjects {
    Write-Title 'D1. 데모 사용자/그룹 생성 (중첩 그룹 포함)'
    Assert-Connected -NeedWrite
    $domain = Get-DemoDomain
    Write-Log "데모 UPN 도메인: $domain" 'INFO'
    $users = @(
        @{ Key = 'User01'; Display = "$($script:DemoPrefix)-User01 (Sales)";   Nick = 'caoptdemouser01' }
        @{ Key = 'User02'; Display = "$($script:DemoPrefix)-User02 (Sales)";   Nick = 'caoptdemouser02' }
        @{ Key = 'User03'; Display = "$($script:DemoPrefix)-User03 (Finance)"; Nick = 'caoptdemouser03' }
        @{ Key = 'User04'; Display = "$($script:DemoPrefix)-User04 (AllStaff)"; Nick = 'caoptdemouser04' }
    )
    foreach ($u in $users) {
        $upn = "$($u.Nick)@$domain"
        $id = ''
        try { $ex = Invoke-CAGraph -Uri ('v1.0/users/{0}?$select=id' -f [uri]::EscapeDataString($upn)); $id = [string]$ex.id; Write-Log "이미 존재(재사용): $upn" 'WARN' } catch { }
        if (-not $id) {
            $body = [ordered]@{
                accountEnabled = $false; displayName = $u.Display; mailNickname = $u.Nick; userPrincipalName = $upn
                passwordProfile = [ordered]@{ forceChangePasswordNextSignIn = $true; password = (New-RandomPassword) }
            }
            $r = Invoke-CAGraph -Method POST -Uri 'v1.0/users' -Body $body
            $id = [string]$r.id
            Write-Log "사용자 생성: $upn (계정 사용 안 함)" 'OK'
        }
        Add-StateItem 'Demo' 'Users' ([ordered]@{ Key = $u.Key; Id = $id; Name = $u.Display; Upn = $upn; Created = (Get-Date).ToString('s') })
    }

    $groups = @(
        @{ Key = 'Sales';    Display = "$($script:DemoPrefix)-Sales";    Members = @('U:User01', 'U:User02') }
        @{ Key = 'Finance';  Display = "$($script:DemoPrefix)-Finance";  Members = @('U:User03') }
        @{ Key = 'AllStaff'; Display = "$($script:DemoPrefix)-AllStaff"; Members = @('G:Sales', 'G:Finance', 'U:User04') }
    )
    foreach ($g in $groups) {
        $id = ''
        $r = Invoke-CAGraph -Uri ('v1.0/groups?$filter=displayName eq ''{0}''&$select=id' -f $g.Display)
        $hit = @($r.value) | Select-Object -First 1
        if ($hit) { $id = [string]$hit.id; Write-Log ("이미 존재(재사용): {0}" -f $g.Display) 'WARN' }
        else {
            $body = [ordered]@{ displayName = $g.Display; mailEnabled = $false; mailNickname = ($g.Display -replace '[^a-zA-Z0-9]', '').ToLower(); securityEnabled = $true; description = 'CA Optimizer demo group - safe to delete' }
            $r = Invoke-CAGraph -Method POST -Uri 'v1.0/groups' -Body $body
            $id = [string]$r.id
            Write-Log ("그룹 생성: {0}" -f $g.Display) 'OK'
        }
        Add-StateItem 'Demo' 'Groups' ([ordered]@{ Key = $g.Key; Id = $id; Name = $g.Display; Created = (Get-Date).ToString('s') })
    }
    # 멤버 추가 (그룹이 먼저 모두 생성된 뒤 수행: 중첩 그룹 지원)
    foreach ($g in $groups) {
        $gid = Get-DemoId 'Groups' $g.Key
        foreach ($m in $g.Members) {
            $kind = $m.Substring(0, 1); $key = $m.Substring(2)
            $mid = if ($kind -eq 'U') { Get-DemoId 'Users' $key } else { Get-DemoId 'Groups' $key }
            try {
                Invoke-CAGraph -Method POST -Uri ('v1.0/groups/{0}/members/$ref' -f $gid) -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$mid" } -RetryBadRequest -MaxRetry 3 | Out-Null
                Write-Log ("멤버 추가: {0} ← {1}" -f $g.Display, $key) 'OK'
            } catch {
                if ($_.Exception.Message -match 'already exist') { Write-Log ("이미 멤버: {0} ← {1}" -f $g.Display, $key) 'INFO' }
                else { Write-Log ("멤버 추가 실패: {0} ← {1}: {2}" -f $g.Display, $key, $_.Exception.Message) 'ERROR' }
            }
        }
    }
    Set-StepDone 'DemoObjects' '사용자 4, 그룹 3(중첩)'
    Write-Talk 'Sales/Finance 그룹이 AllStaff 그룹에 중첩되어 있어, "그룹 이름만 보면 다르지만 실제로는 같은 사용자"인 중복을 찾아내는 것이 핵심입니다.'
    Write-Log 'UI 확인: Entra ID > Users > All users / Groups > All groups (검색: CAOPT-Demo)' 'INFO'
}

function New-DemoPolicyBody {
    param([string]$Name, [string[]]$Users = @(), [string[]]$Groups = @(), [string[]]$Apps = @('All'), [string[]]$ClientApps = @('all'),
          [string[]]$Grant = @(), $Session = $null, $DeviceFilter = $null)
    $usersObj = [ordered]@{}
    if ($Users.Count) { $usersObj['includeUsers'] = @($Users) }
    if ($Groups.Count) { $usersObj['includeGroups'] = @($Groups) }
    $body = [ordered]@{
        displayName = $Name
        state = 'enabledForReportingButNotEnforced'     # ★ 데모 안전장치: 항상 Report-only
        conditions = [ordered]@{
            clientAppTypes = @($ClientApps)
            applications = [ordered]@{ includeApplications = @($Apps) }
            users = $usersObj
        }
    }
    if ($DeviceFilter) { $body['conditions']['devices'] = [ordered]@{ deviceFilter = [ordered]@{ mode = $DeviceFilter.mode; rule = $DeviceFilter.rule } } }
    if ($Grant.Count) { $body['grantControls'] = [ordered]@{ operator = $(if ($Grant.Count -gt 1) { 'AND' } else { 'OR' }); builtInControls = @($Grant) } }
    if ($Session) { $body['sessionControls'] = $Session }
    return $body
}

function New-CADemoPolicies {
    Write-Title 'D2. 데모 중복 CA 정책 10개 생성 (모두 Report-only)'
    Assert-Connected -NeedWrite
    $sales = Get-DemoId 'Groups' 'Sales'; $fin = Get-DemoId 'Groups' 'Finance'; $all = Get-DemoId 'Groups' 'AllStaff'; $u1 = Get-DemoId 'Users' 'User01'
    if (-not ($sales -and $fin -and $all -and $u1)) { Write-Log '데모 사용자/그룹이 없습니다. D1을 먼저 실행하세요.' 'ERROR'; return }
    $P = $script:DemoPrefix
    $sif = [ordered]@{ signInFrequency = [ordered]@{ value = 4; type = 'hours'; isEnabled = $true; authenticationType = 'primaryAndSecondaryAuthentication'; frequencyInterval = 'timeBased' } }
    $defs = @(
        (New-DemoPolicyBody -Name "$P-01 MFA - Sales - AllApps" -Groups @($sales) -Grant @('mfa'))
        (New-DemoPolicyBody -Name "$P-02 MFA - Sales - AllApps (Copy)" -Groups @($sales) -Grant @('mfa'))
        (New-DemoPolicyBody -Name "$P-03 MFA - User01 - Office365" -Users @($u1) -Apps @('Office365') -Grant @('mfa'))
        (New-DemoPolicyBody -Name "$P-04 MFA - Finance - AllApps" -Groups @($fin) -Grant @('mfa'))
        (New-DemoPolicyBody -Name "$P-05 CompliantDevice - Sales - AllApps" -Groups @($sales) -Grant @('compliantDevice'))
        (New-DemoPolicyBody -Name "$P-06 Block LegacyAuth - Sales" -Groups @($sales) -ClientApps @('exchangeActiveSync', 'other') -Grant @('block'))
        (New-DemoPolicyBody -Name "$P-07 Block LegacyAuth - Finance" -Groups @($fin) -ClientApps @('exchangeActiveSync', 'other') -Grant @('block'))
        (New-DemoPolicyBody -Name "$P-08 MFA - AllStaff(Nested) - AllApps" -Groups @($all) -Grant @('mfa'))
        (New-DemoPolicyBody -Name "$P-09 SignInFrequency 4h - Sales - Office365" -Groups @($sales) -Apps @('Office365') -Session $sif)
        (New-DemoPolicyBody -Name "$P-10 Block Kiosk Devices - AllStaff" -Groups @($all) -Grant @('block') -DeviceFilter @{ mode = 'include'; rule = 'device.displayName -startsWith "CAOPT-KIOSK"' })
    )
    $existing = @(Get-CAPolicies -Refresh)
    foreach ($b in $defs) {
        $hit = @($existing | Where-Object { $_.displayName -eq $b['displayName'] }) | Select-Object -First 1
        if ($hit) {
            Write-Log ("이미 존재(재사용): {0}" -f $b['displayName']) 'WARN'
            Add-StateItem 'Demo' 'Policies' ([ordered]@{ Key = $b['displayName']; Id = [string]$hit.id; Name = $b['displayName']; Created = (Get-Date).ToString('s') })
            continue
        }
        try {
            # 새로 만든 그룹/사용자가 CA 서비스에 복제되기 전이면 400이 날 수 있음 → 재시도
            $r = Invoke-CAGraph -Method POST -Uri 'v1.0/identity/conditionalAccess/policies' -Body $b -RetryBadRequest -MaxRetry 4
            Add-StateItem 'Demo' 'Policies' ([ordered]@{ Key = $b['displayName']; Id = [string]$r.id; Name = [string]$r.displayName; Created = (Get-Date).ToString('s') })
            Write-Log ("CA 생성(Report-only): {0}" -f $r.displayName) 'OK'
        } catch { Write-Log ("CA 생성 실패: {0} - {1}" -f $b['displayName'], $_.Exception.Message) 'ERROR' }
    }
    $script:Cache.Policies = $null
    Set-StepDone 'DemoPolicies' ("{0}개" -f @($script:State.Demo.Policies).Count)
    Write-Talk '실무에서 흔한 패턴 그대로입니다: 복사본 정책, 개별 사용자용 예외 정책, 부서별로 쪼개진 동일 정책, 상위 그룹 정책과 겹치는 하위 그룹 정책.'
    Write-Log 'UI 확인: Conditional Access > Policies (검색: CAOPT-Demo, 상태: Report-only)' 'INFO'
}

function Show-DemoScenario {
    Write-Title '데모 시나리오 & 예상 결과 (발표자용)'
    @'
  [구성]  Sales{User01,User02}, Finance{User03} ⊂ AllStaff{+User04}   ← 중첩 그룹
  [정책]  01/02 MFA-Sales-AllApps (완전 중복)        03 MFA-User01-Office365
          04 MFA-Finance-AllApps                     05 CompliantDevice-Sales-AllApps
          06/07 Block LegacyAuth - Sales / Finance   08 MFA-AllStaff(Nested)-AllApps
          09 SignInFrequency 4h - Sales - Office365  10 Block Kiosk Devices(device filter) - AllStaff

  [메뉴 4 예상]  완전 중복: 01=02
                 포함 관계: 01·02·04 ⊂ 08 (중첩 그룹), 03 ⊂ 01/02/08 (User01∈Sales∈AllStaff, Office365 ⊂ All)
                 통합 후보: 01/02 + 05 (제어 통합), 06 + 07 (대상 통합)
  [메뉴 5 예상]  User01 → MFA가 01·02·03·08 네 곳에서 중복, 03은 08에 포함 → 불필요
                 Sales 그룹 → 상위 그룹(AllStaff) 경유로 08·10 적용
                 CAOPT-KIOSK-01(시뮬레이션) → 10번 디바이스 필터 일치(차단)
                 [v1.0.4] User01 ⇄ KIOSK-01(로그인 시뮬레이션) → 사용자 조건까지 AND 평가 → 디바이스 단독 대비 적용 수 정확
                 [v1.0.4] 리포트 1 기준선: 그룹 범위 정책만 있는 항목은 "◐ 부분 충족"으로 표시
  [메뉴 6 예상]  활성 10개 → 약 5개 (01·02·03·04 삭제, 06+07 병합)
                 남는 정책: 05, 08, 09, 10, 신규 P001(Block LegacyAuth Sales+Finance)
                 대상별 교차 검증: 모든 대상 "✔ 유지" (보안 수준 손실 없음)
'@ | Write-Host
}

function Invoke-CADemoAnalysis {
    Write-Title 'D3. 데모 분석 실행 (전체 분석 → 대상 분석 → 최적안)'
    Assert-Connected
    $u1 = @($script:State.Demo.Users | Where-Object { $_.Key -eq 'User01' }) | Select-Object -First 1
    $sales = Get-DemoId 'Groups' 'Sales'; $all = Get-DemoId 'Groups' 'AllStaff'
    if (-not ($u1 -and $sales -and $all)) { Write-Log '데모 객체가 State에 없습니다. D1/D2를 먼저 실행하세요.' 'ERROR'; return }
    Invoke-CAGlobalAnalysis -NameFilter $script:DemoPrefix
    Write-Talk '리포트 1: 완전 중복(01=02), 중첩 그룹 때문에 숨어 있던 포함 관계(01·02·04 ⊂ 08)를 자동으로 찾아냅니다.'
    $kiosk = 'simdevice:displayName=CAOPT-KIOSK-01&operatingSystem=Windows&trustType=AzureAD&isCompliant=false'
    Invoke-CATargetAnalysis -NameFilter $script:DemoPrefix -Inputs @($u1.Upn, "group:$sales", "group:$all", $kiosk, ($u1.Upn + ' | ' + $kiosk))
    Write-Talk '리포트 2: 특정 사용자/그룹/디바이스 입장에서 어떤 정책이 왜 적용되는지, 무엇이 중복인지 근거와 함께 보여줍니다.'
    New-CAOptimizationProposal -NameFilter $script:DemoPrefix
    Write-Talk '리포트 3: 정책 수를 줄이면서도 대상별 보안 제어가 그대로 유지됨(✔ 유지)을 교차 검증합니다.'
    Set-StepDone 'DemoRun' '분석 3종 완료'
}

function Invoke-CADemoEndToEnd {
    Write-Title '원클릭 E2E 데모'
    Assert-Connected -NeedWrite
    New-CADemoObjects
    New-CADemoPolicies
    Write-Log 'Entra 디렉터리 복제 대기 (30초) - 그룹 중첩/멤버십 반영' 'INFO'
    Start-Sleep -Seconds 30
    Invoke-CADemoAnalysis
    Write-Log '데모 완료. 종료 후 Cleanup 메뉴(C → 1 또는 4)로 데모 객체를 모두 정리하세요.' 'OK'
}
#endregion

#region ===== 15. Cleanup =========================================================================
function Remove-GraphObject([string]$Uri, [string]$Label) {
    try { Invoke-CAGraph -Method DELETE -Uri $Uri | Out-Null; Write-Log "삭제: $Label" 'OK'; return $true }
    catch {
        if ((Get-HttpStatus $_) -eq 404) { Write-Log "이미 없음: $Label" 'INFO'; return $true }
        Write-Log ("삭제 실패: {0} - {1}" -f $Label, $_.Exception.Message) 'ERROR'; return $false
    }
}

function Test-GraphExists([string]$Uri) {
    try { Invoke-CAGraph -Uri $Uri -MaxRetry 1 | Out-Null; return $true } catch { if ((Get-HttpStatus $_) -eq 404) { return $false }; return $true }
}

function Remove-CADemoObjects {
    param([switch]$Force)
    Write-Title 'C1. 데모 객체 삭제 (CA 정책 → 그룹 → 사용자 → 휴지통 영구 삭제)'
    Assert-Connected -NeedWrite
    if (-not $Force -and -not (Confirm-Action ("'{0}' 접두어의 데모 CA 정책/그룹/사용자를 영구 삭제합니다." -f $script:DemoPrefix))) { Write-Log '취소됨' 'WARN'; return }
    $verify = New-Object System.Collections.Generic.List[object]

    # 1) CA 정책: State 기록 + 이름 접두어 검색(State 유실 대비) 이중 확인
    $pol = @{}
    foreach ($p in @($script:State.Demo.Policies)) { if ($p.Id) { $pol[[string]$p.Id] = [string]$p.Name } }
    foreach ($p in @(Get-CAPolicies -Refresh)) { if ($p.displayName -like "$($script:DemoPrefix)-*") { $pol[[string]$p.id] = [string]$p.displayName } }
    foreach ($id in @($pol.Keys)) {
        [void](Remove-GraphObject "v1.0/identity/conditionalAccess/policies/$id" ("CA: " + $pol[$id]))
        $verify.Add([pscustomobject]@{ '유형' = 'CA 정책'; '이름' = $pol[$id]; Uri = "v1.0/identity/conditionalAccess/policies/$id"; Deleted = "" })
    }

    # 2) 그룹
    $grp = @{}
    foreach ($g in @($script:State.Demo.Groups)) { if ($g.Id) { $grp[[string]$g.Id] = [string]$g.Name } }
    try { foreach ($g in @(Invoke-CAGraph -Uri ('v1.0/groups?$filter=startswith(displayName,''{0}'')&$select=id,displayName' -f $script:DemoPrefix) -All)) { $grp[[string]$g.id] = [string]$g.displayName } } catch { }
    foreach ($id in @($grp.Keys)) {
        [void](Remove-GraphObject "v1.0/groups/$id" ("그룹: " + $grp[$id]))
        $verify.Add([pscustomobject]@{ '유형' = '그룹'; '이름' = $grp[$id]; Uri = "v1.0/groups/$id"; Deleted = "v1.0/directory/deletedItems/$id" })
    }

    # 3) 사용자
    $usr = @{}
    foreach ($u in @($script:State.Demo.Users)) { if ($u.Id) { $usr[[string]$u.Id] = [string]$u.Name } }
    try { foreach ($u in @(Invoke-CAGraph -Uri ('v1.0/users?$filter=startswith(displayName,''{0}'')&$select=id,displayName' -f $script:DemoPrefix) -All)) { $usr[[string]$u.id] = [string]$u.displayName } } catch { }
    foreach ($id in @($usr.Keys)) {
        [void](Remove-GraphObject "v1.0/users/$id" ("사용자: " + $usr[$id]))
        $verify.Add([pscustomobject]@{ '유형' = '사용자'; '이름' = $usr[$id]; Uri = "v1.0/users/$id"; Deleted = "v1.0/directory/deletedItems/$id" })
    }

    # 4) 휴지통(Deleted items) 영구 삭제 — 소프트 삭제 반영 지연이 있어 재시도
    $soft = @($verify | Where-Object { $_.Deleted })
    if ($soft.Count) {
        Write-Log '휴지통 반영 대기 (10초) 후 영구 삭제' 'INFO'
        Start-Sleep -Seconds 10
        foreach ($v in $soft) {
            if (Test-GraphExists $v.Deleted) {
                try { Invoke-CAGraph -Method DELETE -Uri $v.Deleted -RetryBadRequest -MaxRetry 3 | Out-Null; Write-Log ("영구 삭제: {0}" -f $v.'이름') 'OK' }
                catch { Write-Log ("영구 삭제 실패(30일 후 자동 삭제): {0} - {1}" -f $v.'이름', $_.Exception.Message) 'WARN' }
            }
        }
    }

    # 5) 검증
    $report = foreach ($v in $verify) {
        $live = Test-GraphExists $v.Uri
        $bin = $false; if ($v.Deleted) { $bin = Test-GraphExists $v.Deleted }
        [pscustomobject]@{ '유형' = $v.'유형'; '이름' = $v.'이름'; '활성 상태' = $(if ($live) { '남아 있음' } else { '삭제됨' }); '휴지통' = $(if (-not $v.Deleted) { '-' } elseif ($bin) { '남아 있음' } else { '없음' }) }
    }
    if ($report) { $report | Format-Table -AutoSize | Out-String | Write-Host }
    $left = @($report | Where-Object { $_.'활성 상태' -eq '남아 있음' -or $_.'휴지통' -eq '남아 있음' })
    if (-not $left.Count) {
        $script:State.Demo['Users'] = @(); $script:State.Demo['Groups'] = @(); $script:State.Demo['Policies'] = @()
        $script:State.Steps['DemoObjects'] = ''; $script:State.Steps['DemoPolicies'] = ''; $script:State.Steps['DemoRun'] = ''
        Set-StepDone 'Cleanup' '데모 객체 완전 삭제'
        Write-Log '데모 객체 Cleanup 완료 (잔여 0)' 'OK'
    } else { Write-Log ("잔여 {0}건 → 권한/복제 지연 확인 후 다시 실행" -f $left.Count) 'WARN' }
    $script:Cache.Policies = $null
    Write-Log 'UI 확인: Users > Deleted users, Groups > Deleted groups, Conditional Access > Policies (검색: CAOPT-Demo), Audit logs' 'INFO'
}

function Remove-CAProposedPolicies {
    param([switch]$Force)
    Write-Title 'C2. Report-only로 배포한 제안 정책 삭제'
    Assert-Connected -NeedWrite
    $pol = @{}
    foreach ($p in @($script:State.Proposed)) { if ($p.Id) { $pol[[string]$p.Id] = [string]$p.Name } }
    foreach ($p in @(Get-CAPolicies -Refresh)) { if ($p.displayName -like "$($script:PropPrefix)-*") { $pol[[string]$p.id] = [string]$p.displayName } }
    if (-not $pol.Count) { Write-Log '삭제할 제안 정책이 없습니다.' 'INFO'; $script:State['Proposed'] = @(); Save-State; return }
    $pol.Values | ForEach-Object { Write-Host ('  - ' + $_) }
    if (-not $Force -and -not (Confirm-Action ("제안 정책 {0}개를 삭제합니다." -f $pol.Count))) { Write-Log '취소됨' 'WARN'; return }
    $fail = 0
    foreach ($id in @($pol.Keys)) { if (-not (Remove-GraphObject "v1.0/identity/conditionalAccess/policies/$id" ("CA: " + $pol[$id]))) { $fail++ } }
    if (-not $fail) { $script:State['Proposed'] = @(); $script:State.Steps['Deploy'] = '' }
    $script:Cache.Policies = $null
    Save-State
}

function Remove-LocalArtifacts {
    param([switch]$Force)
    Write-Title 'C3. 로컬 결과물 삭제'
    Write-Host ("  대상: {0}  (Reports, Snapshots, 로그, state.json)" -f $WorkRoot) -ForegroundColor Yellow
    Write-Host '  ※ 스냅샷(백업)도 삭제됩니다. 고객 전달용 리포트는 먼저 다른 위치로 복사하세요.' -ForegroundColor Yellow
    if (-not $Force -and -not (Confirm-Action '로컬 결과물을 모두 삭제합니다.')) { Write-Log '취소됨' 'WARN'; return }
    foreach ($p in @($script:ReportDir, $script:SnapshotDir, $script:LogPath, $script:StatePath)) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if ((Test-Path -LiteralPath $WorkRoot) -and -not @(Get-ChildItem -LiteralPath $WorkRoot -Force).Count) { Remove-Item -LiteralPath $WorkRoot -Force }
    $keepModuleFlag = $script:State.ModuleInstalledByScript
    $script:State = New-DefaultState
    $script:State['ModuleInstalledByScript'] = $keepModuleFlag
    Write-Log ("로컬 결과물 삭제 완료: {0}" -f $WorkRoot) 'OK'
}

function Invoke-FullCleanup {
    Write-Title 'C4. 전체 정리 (원격 객체 + 로컬 + 연결 + 모듈)'
    Write-Host '  순서: ① 데모 객체 ② 제안 정책 ③ Graph 연결 해제 ④ (스크립트가 설치한 경우) 모듈 제거 ⑤ 로컬 결과물' -ForegroundColor Yellow
    if (-not (Confirm-Action '스크립트가 만든 모든 객체를 정리합니다.')) { Write-Log '취소됨' 'WARN'; return }
    try { Remove-CADemoObjects -Force } catch { Write-Log ("데모 객체 정리 오류: " + $_.Exception.Message) 'ERROR' }
    try { Remove-CAProposedPolicies -Force } catch { Write-Log ("제안 정책 정리 오류: " + $_.Exception.Message) 'ERROR' }
    try { if (Get-MgContext) { Disconnect-MgGraph | Out-Null; Write-Log 'Graph 연결 해제 (토큰 캐시 제거)' 'OK' } } catch { }
    $script:Auth = $null   # 메모리의 리프레시 토큰 제거
    if ($script:State.ModuleInstalledByScript) {
        $ans = Read-Host '이 스크립트가 설치한 Microsoft.Graph.Authentication 모듈도 제거할까요? (y/N)'
        if ($ans -match '^(y|yes)$') {
            try { Remove-Module Microsoft.Graph.Authentication -Force -ErrorAction SilentlyContinue; Uninstall-Module Microsoft.Graph.Authentication -AllVersions -Force; Write-Log '모듈 제거 완료' 'OK' }
            catch { Write-Log ('모듈 제거 실패(새 세션에서 Uninstall-Module 실행): ' + $_.Exception.Message) 'WARN' }
        }
    }
    Remove-LocalArtifacts -Force
    $script:Cache = @{ Policies = $null; Names = @{}; Transitive = @{}; LastTargets = $null; Precise = @{} }
    Write-Log '전체 정리 완료' 'OK'
}
#endregion

#region ===== 16. 결과 확인용 UI 경로 / State 보기 ===============================================
function Get-UIPathRows {
    @(
        [pscustomobject]@{ '확인 항목' = 'CA 정책 목록/상태';           'UI 경로' = 'Entra 관리 센터 > Entra ID(또는 Protection) > Conditional Access > Policies';                   '비고' = '검색창에 CAOPT 입력 → 데모/제안 정책 확인' }
        [pscustomobject]@{ '확인 항목' = '정책별 사용자/리소스/조건/제어'; 'UI 경로' = 'Conditional Access > Policies > [정책 선택]';                                                    '비고' = '리포트의 "사용자/그룹/역할", "대상 리소스", "조건", "제어" 열과 대조' }
        [pscustomobject]@{ '확인 항목' = '사용자/디바이스별 적용 시뮬레이션'; 'UI 경로' = 'Conditional Access > Policies > What If';                                                    '비고' = '메뉴 5 대상 분석 결과와 교차 확인' }
        [pscustomobject]@{ '확인 항목' = 'Report-only 영향 분석';         'UI 경로' = 'Conditional Access > Insights and reporting';                                                     '비고' = 'Log Analytics 연동 필요. 신규(병합) 정책 비교 검증' }
        [pscustomobject]@{ '확인 항목' = '로그인 단위 CA 결과';           'UI 경로' = 'Entra ID > Monitoring & health > Sign-in logs > [로그인] > Conditional Access / Report-only 탭'; '비고' = '정책별 Success/Failure/Not applied' }
        [pscustomobject]@{ '확인 항목' = '데모 사용자';                   'UI 경로' = 'Entra ID > Users > All users';                                                                    '비고' = '검색: CAOPT-Demo (계정 사용 안 함 상태)' }
        [pscustomobject]@{ '확인 항목' = '데모 그룹/중첩 구조';           'UI 경로' = 'Entra ID > Groups > All groups > CAOPT-Demo-AllStaff > Members';                                  '비고' = 'Sales/Finance 그룹이 구성원으로 중첩' }
        [pscustomobject]@{ '확인 항목' = '디바이스 속성(필터 평가 근거)';  'UI 경로' = 'Entra ID > Devices > All devices > [디바이스]';                                                    '비고' = 'OS/조인 유형/준수 여부/확장 특성' }
        [pscustomobject]@{ '확인 항목' = 'Named locations / 인증 강도';   'UI 경로' = 'Conditional Access > Named locations / Authentication strengths';                                  '비고' = '리포트의 위치/인증 강도 이름 대조' }
        [pscustomobject]@{ '확인 항목' = '생성/삭제 감사 기록';           'UI 경로' = 'Entra ID > Monitoring & health > Audit logs';                                                     '비고' = 'Service: Conditional Access / Core Directory, 활동: Add/Delete policy, user, group' }
        [pscustomobject]@{ '확인 항목' = 'Cleanup 결과';                  'UI 경로' = 'Entra ID > Users > Deleted users / Groups > Deleted groups';                                        '비고' = '영구 삭제 후 목록에 없어야 정상' }
    )
}

function Show-StateAndUI {
    Write-Title 'S. 상태(State) / 결과 확인 UI 경로'
    Write-Host ("  State 파일 : {0}" -f $script:StatePath)
    Write-Host ("  테넌트     : {0} ({1})  계정: {2}  모드: {3}" -f $script:State.TenantName, $script:State.TenantId, $script:State.Account, $script:State.ConnectMode)
    Write-Host ''
    Write-Host '  [단계별 진행 상태]' -ForegroundColor Cyan
    foreach ($k in $script:State.Steps.Keys) { Write-Host ("   {0,-14}: {1}" -f $k, $(if ($script:State.Steps[$k]) { $script:State.Steps[$k] } else { '-' })) }
    Write-Host ''
    Write-Host ("  [데모 객체] 사용자 {0} / 그룹 {1} / CA {2}   [제안 정책 배포] {3}" -f @($script:State.Demo.Users).Count, @($script:State.Demo.Groups).Count, @($script:State.Demo.Policies).Count, @($script:State.Proposed).Count) -ForegroundColor Cyan
    Write-Host ("  [최근 스냅샷] {0}" -f $script:State.LastSnapshot)
    Write-Host ("  [최근 제안 JSON] {0}" -f $script:State.LastProposalJson)
    Write-Host ''
    Write-Host '  [최근 리포트]' -ForegroundColor Cyan
    @($script:State.Reports) | Select-Object -Last 8 | ForEach-Object { Write-Host ("   {0}  {1}" -f $_.Created, $_.Path) }
    Write-Host ''
    Get-UIPathRows | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
    $open = Read-Host '가장 최근 리포트를 열까요? (y/N)'
    if ($open -match '^(y|yes)$') { $last = @($script:State.Reports) | Select-Object -Last 1; if ($last) { Open-File $last.Path } }
}
#endregion

#region ===== 17. Menu Launcher ===================================================================
function Write-MenuLine([string]$Key, [string]$Text, [string]$Step = '') {
    $mark = ''
    if ($Step -and $script:State.Steps[$Step]) { $mark = '  [완료 ' + (($script:State.Steps[$Step] -split '\|')[0].Trim()) + ']' }
    Write-Host ('   {0,-3} {1}' -f $Key, $Text) -NoNewline
    Write-Host $mark -ForegroundColor Green
}

function Show-Header {
    Clear-Host
    $ctx = $null; try { $ctx = Get-MgContext } catch { }
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
    Write-Host ('  Conditional Access Optimizer v{0}   |   PowerShell {1} ({2})' -f $script:Version, $PSVersionTable.PSVersion, $PSVersionTable.PSEdition) -ForegroundColor Cyan
    if ($ctx) { $ci = Get-CAConnInfo; Write-Host ('  연결: {0} | {1} | 모드: {2}' -f $script:State.TenantName, $ci.Account, $script:State.ConnectMode) -ForegroundColor Green }
    else { Write-Host '  연결: 미연결 (메뉴 1 또는 2)' -ForegroundColor Yellow }
    Write-Host ('  작업 폴더: {0}' -f $WorkRoot) -ForegroundColor DarkGray
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
}

function Read-NameFilter {
    $f = Read-Host ("분석할 정책 이름 접두어 (Enter = 전체 정책, 예: {0})" -f $script:DemoPrefix)
    if ($f) { return $f.Trim() }
    return ''
}

function Show-MainMenu {
    Show-Header
    Write-Host ' [사전 준비]' -ForegroundColor White
    Write-MenuLine '0' '로컬 PowerShell 사전 점검 (버전/모듈/정책/네트워크)' 'Precheck'
    Write-MenuLine '1' 'Microsoft Graph 연결 - 읽기 전용(분석)' 'Connect'
    Write-MenuLine '2' 'Microsoft Graph 연결 - 쓰기(데모/배포/정리)'
    Write-MenuLine '3' '현재 CA 정책 스냅샷 백업 (JSON)' 'Snapshot'
    Write-Host ' [분석 / 최적화]' -ForegroundColor White
    Write-MenuLine '4' '[요청1] 전체 CA 중복/중첩 분석 → HTML' 'Analysis'
    Write-MenuLine '5' '[요청2] 사용자/그룹/디바이스(Entra 객체) 대상 분석 → HTML' 'Target'
    Write-MenuLine '6' '[요청3] 최적 CA 정책 제안 (1+2 종합) → HTML + JSON' 'Proposal'
    Write-MenuLine '7' '제안 정책을 Report-only로 배포 (선택)' 'Deploy'
    Write-Host ' [고객 데모 / 정리 / 기타]' -ForegroundColor White
    Write-MenuLine 'D' '고객 데모 메뉴'
    Write-MenuLine 'C' 'Cleanup 메뉴'
    Write-MenuLine 'S' '상태(State) 보기 / 결과 확인 UI 경로'
    Write-MenuLine 'Q' '종료'
    Write-Host ('-' * 78) -ForegroundColor DarkCyan
}

function Show-DemoMenu {
    while ($true) {
        Show-Header
        Write-Host ' [고객 데모]  ※ 모든 데모 CA는 Report-only, 데모 사용자는 로그인 불가 상태로 생성' -ForegroundColor White
        Write-MenuLine '1' '데모 사용자 4명 / 그룹 3개(중첩) 생성' 'DemoObjects'
        Write-MenuLine '2' '데모 중복 CA 정책 10개 생성 (Report-only)' 'DemoPolicies'
        Write-MenuLine '3' '데모 분석 실행 (전체 분석 → 대상 분석 → 최적안)' 'DemoRun'
        Write-MenuLine '4' '원클릭 E2E 데모 (1 → 2 → 복제 대기 → 3)'
        Write-MenuLine '5' '데모 시나리오 & 예상 결과 보기 (발표자용)'
        Write-MenuLine 'B' '뒤로'
        $s = (Read-Host '선택').Trim().ToUpper()
        if ($s -eq 'B' -or $s -eq '') { return }
        try {
            switch ($s) {
                '1' { New-CADemoObjects }
                '2' { New-CADemoPolicies }
                '3' { Invoke-CADemoAnalysis }
                '4' { Invoke-CADemoEndToEnd }
                '5' { Show-DemoScenario }
                default { Write-Log '잘못된 선택' 'WARN' }
            }
        } catch { Write-Log ('오류: ' + $_.Exception.Message) 'ERROR' }
        Wait-Key
    }
}

function Show-CleanupMenu {
    while ($true) {
        Show-Header
        Write-Host ' [Cleanup]  ※ State 기록 + 이름 접두어(CAOPT-) 검색으로 이중 확인 후 삭제' -ForegroundColor White
        Write-MenuLine '1' '데모 객체 삭제 (CA → 그룹 → 사용자 → 휴지통 영구 삭제 → 검증)' 'Cleanup'
        Write-MenuLine '2' 'Report-only로 배포한 제안 정책 삭제'
        Write-MenuLine '3' '로컬 결과물 삭제 (Reports / Snapshots / 로그 / State)'
        Write-MenuLine '4' '전체 정리 (1 + 2 + 연결 해제 + 설치 모듈 + 3)'
        Write-MenuLine 'B' '뒤로'
        $s = (Read-Host '선택').Trim().ToUpper()
        if ($s -eq 'B' -or $s -eq '') { return }
        try {
            switch ($s) {
                '1' { Remove-CADemoObjects }
                '2' { Remove-CAProposedPolicies }
                '3' { Remove-LocalArtifacts }
                '4' { Invoke-FullCleanup }
                default { Write-Log '잘못된 선택' 'WARN' }
            }
        } catch { Write-Log ('오류: ' + $_.Exception.Message) 'ERROR' }
        Wait-Key
    }
}

# ---------------------------------- Main ----------------------------------
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
Initialize-WorkFolder
$script:State = Import-State
$quit = $false
while (-not $quit) {
    Show-MainMenu
    $sel = (Read-Host '선택').Trim().ToUpper()
    try {
        switch ($sel) {
            '0' { Invoke-Precheck }
            '1' { Connect-CAGraph -Mode Read }
            '2' { Connect-CAGraph -Mode Write }
            '3' { Backup-CASnapshot }
            '4' { Invoke-CAGlobalAnalysis -NameFilter (Read-NameFilter) }
            '5' { Invoke-CATargetAnalysis -NameFilter (Read-NameFilter) }
            '6' { New-CAOptimizationProposal -NameFilter (Read-NameFilter) }
            '7' { Publish-CAProposal }
            'D' { Show-DemoMenu }
            'C' { Show-CleanupMenu }
            'S' { Show-StateAndUI }
            'Q' { $quit = $true }
            default { Write-Log '잘못된 선택입니다.' 'WARN' }
        }
    } catch {
        Write-Log ('오류: ' + $_.Exception.Message) 'ERROR'
        Write-Log '권한(동의된 Scope), Entra 역할, 연결 상태를 확인하세요. (메뉴 S, 로그 파일 참고)' 'WARN'
    }
    if (-not $quit -and $sel -notin @('D', 'C')) { Wait-Key }
}
Save-State
Write-Host ''
Write-Host '종료합니다. Graph 연결은 유지됩니다. (완전 정리는 C → 4)' -ForegroundColor Cyan
#endregion
