# CA-Optimizer v1.0.4

**Microsoft Entra ID 조건부 액세스(Conditional Access) 최적화 도구**

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207.x-5391FE?logo=powershell&logoColor=white)
![Graph](https://img.shields.io/badge/Microsoft%20Graph-v1.0-0E8C8C)
![Version](https://img.shields.io/badge/version-1.0.4-0E2A47)

조건부 액세스(CA) 정책은 시간이 지날수록 쌓입니다. 복사본 정책, 개별 사용자용 예외 정책, 부서별로 쪼개진 동일 정책, 상위 그룹 정책에 가려진 하위 그룹 정책… 새 담당자가 테넌트를 인수하면 어떤 정책이 정말 필요한지 일일이 확인하기 어렵습니다.

**CA-Optimizer**는 Microsoft Graph로 모든 CA 정책을 읽어 **중첩 그룹 때문에 숨어 있는 중복**까지 찾아내고, 특정 사용자/그룹/디바이스 기준으로 분석한 뒤, **보안 수준을 유지하면서 더 적은 수의 정책**을 제안하는 PowerShell Menu Launcher 스크립트입니다. 분석 과정에서 사용자 로그인에는 아무런 영향을 주지 않습니다.

<img width="1920" height="1160" alt="CA-Optimizer_v1 0 4_overview_ko" src="https://github.com/user-attachments/assets/93127e9e-1980-48b7-92b3-f3e6f4f227ed" />

---

## 주요 기능

| 구분 | 기능 | 결과물 |
|---|---|---|
| **요청 1** | 전체 CA 중복/중첩 분석 | HTML |
| **요청 2** | 특정 사용자·그룹·디바이스(모든 Entra 객체) 대상 분석 + **사용자 × 디바이스 로그인 시뮬레이션** | HTML |
| **요청 3** | 1 + 2를 종합한 최적 CA 정책 제안, 대상별 Before/After 교차 검증 | HTML + JSON |
| 고객 데모 | 샘플 사용자·중첩 그룹·중복 CA 10개 생성 후 전체 분석 실행 | HTML 3종 |
| Cleanup | 스크립트가 만든 모든 객체를 의존 순서대로 삭제하고 검증 | 콘솔 요약 |

### 전체 분석(메뉴 4)이 찾는 항목

| 유형 | 의미 |
|---|---|
| 완전 중복 | 조건과 제어가 모두 동일 |
| 포함 관계(불필요 정책) | 정책 A가 정책 B에 완전히 포함됨 — **전이적(중첩) 그룹 멤버십** 반영 |
| 제어 통합 가능 | 대상·앱이 같고 제어만 달라 하나로 합칠 수 있음 |
| 대상(사용자) 통합 가능 | 제어·앱이 같고 대상만 달라 하나로 합칠 수 있음 |
| 리소스(앱) 통합 가능 | 대상·제어가 같고 클라우드 앱만 다름 |
| 차단 정책에 가려짐 | 차단 정책이 이미 덮고 있어 실효가 없는 정책 |
| 부분 중첩 | 동일 제어가 겹치는 사용자·리소스에 반복 적용 |
| 위생 점검 | 긴급(Break-glass) 계정 제외 누락, 삭제된 객체 참조, 사용 안 함 / Report-only 정책 |
| **Zero Trust 기준선(9개)** | 레거시 인증 차단, 관리자 역할 MFA, 모든 사용자 MFA, Azure 관리 MFA, 게스트 MFA, 로그인 위험, 사용자 위험, 규정 준수/하이브리드 조인 디바이스, 디바이스 코드 흐름 차단 |

**v1.0.4 — 범위 인식 기준선:** 요구 범위 전체(예: 모든 사용자, 긴급 계정 제외는 허용)를 대상으로 하는 **사용(On)** 정책이 있을 때만 **충족**입니다. 일부 그룹만 대상이거나 Report-only뿐이면 **부분 충족**으로 표시하고 그 이유를 함께 보여줍니다.

### 대상 분석 입력 형식(메뉴 5)

여러 대상은 `,` 또는 `;`로 구분하며, CSV/TXT 파일 경로도 입력할 수 있습니다.

| 입력 | 예시 |
|---|---|
| 사용자 UPN | `user01@contoso.com` |
| 그룹(표시 이름) | `group:Sales Team` |
| 디바이스(표시 이름) | `device:LAPTOP-001` |
| ObjectId / deviceId | `00000000-0000-0000-0000-000000000000` (유형 자동 판별) |
| 시뮬레이션 디바이스 | `simdevice:displayName=KIOSK-01&operatingSystem=Windows&trustType=AzureAD&isCompliant=false` |
| **사용자 × 디바이스 (v1.0.4)** | `user01@contoso.com \| device:LAPTOP-001` |
| 파일 | `C:\temp\targets.csv` (`Identity`, `Id`, `UserPrincipalName` 열) 또는 `.txt` (한 줄에 1개) |

예시 — 한 번에 대상 3개 분석:

```text
user01@contoso.com, group:Sales Team, user01@contoso.com | device:LAPTOP-001
```

> 디바이스 단독 분석은 사용자 조건을 평가하지 않으므로 실제 로그인보다 적용 정책 수가 많게 집계될 수 있습니다. 실제 로그인처럼 사용자와 디바이스 조건을 함께(AND) 평가하려면 `사용자 | 디바이스` 형식을 사용하세요.

---

## 메뉴 구성

```text
 [사전 준비]
   0   로컬 PowerShell 사전 점검 (버전/모듈/정책/네트워크)
   1   Microsoft Graph 연결 - 읽기 전용(분석)
   2   Microsoft Graph 연결 - 쓰기(데모/배포/정리)
   3   현재 CA 정책 스냅샷 백업 (JSON)
 [분석 / 최적화]
   4   [요청1] 전체 CA 중복/중첩 분석 → HTML
   5   [요청2] 사용자/그룹/디바이스(Entra 객체) 대상 분석 → HTML
   6   [요청3] 최적 CA 정책 제안 (1+2 종합) → HTML + JSON
   7   제안 정책을 Report-only로 배포 (선택)
 [고객 데모 / 정리 / 기타]
   D   고객 데모 메뉴
   C   Cleanup 메뉴
   S   상태(State) 보기 / 결과 확인 UI 경로
   Q   종료
```

**고객 데모 메뉴(D):** 1 데모 사용자 4명 / 그룹 3개(중첩) 생성 · 2 데모 중복 CA 정책 10개 생성(Report-only) · 3 분석 3종 실행 · 4 원클릭 E2E 데모 · 5 발표자용 시나리오 & 예상 결과

**Cleanup 메뉴(C):** 1 데모 객체 삭제(CA → 그룹 → 사용자 → 휴지통 영구 삭제 → 검증) · 2 배포한 제안 정책 삭제 · 3 로컬 결과물 삭제 · 4 전체 정리(1 + 2 + 연결 해제 + 설치 모듈 + 3)

---

## 요구 사항

| 항목 | 내용 |
|---|---|
| PowerShell | Windows PowerShell **5.1** 또는 PowerShell **7.x** (Windows, macOS, Linux) |
| 모듈 | `Microsoft.Graph.Authentication` v2.x 만 사용 (메뉴 0에서 CurrentUser 범위 설치 제안) |
| 라이선스 | Microsoft Entra ID P1 이상 |
| Graph 권한 — 분석 | `Policy.Read.All`, `Directory.Read.All`, `Application.Read.All` |
| Graph 권한 — 데모/배포/정리 | 위 권한 + `Policy.ReadWrite.ConditionalAccess`, `User.ReadWrite.All`, `Group.ReadWrite.All` |
| Entra 역할 — 분석 | Global Reader 또는 Security Reader |
| Entra 역할 — 데모 | Conditional Access Administrator + User Administrator + Groups Administrator (또는 Global Administrator) |

## 빠른 시작

```powershell
# 1. CA-Optimizer_v1.0.4.ps1 다운로드 (반드시 UTF-8 with BOM 유지)
Unblock-File .\CA-Optimizer_v1.0.4.ps1

# 2. 현재 세션에서만 스크립트 실행 허용
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 3. 실행
.\CA-Optimizer_v1.0.4.ps1
# 옵션
.\CA-Optimizer_v1.0.4.ps1 -WorkRoot D:\CAOPT -Prefix CAOPT -NoAutoOpen
```

| 매개변수 | 기본값 | 용도 |
|---|---|---|
| `-WorkRoot` | `$HOME\CAOptimizer` | State, 리포트, 스냅샷, 로그 저장 폴더 |
| `-Prefix` | `CAOPT` | 스크립트가 만드는 모든 객체의 이름 접두어 (Cleanup 검색 키) |
| `-NoAutoOpen` | 꺼짐 | HTML 리포트 자동 열기 안 함 |

### 권장 실행 순서

| 시나리오 | 메뉴 순서 |
|---|---|
| 고객 테넌트 분석 | `0 → 1 → 3 → 4 → 5 → 6` (읽기 전용, 변경 없음) |
| 고객 데모 | `0 → 2 → D→5 → D→4 → S → C→1` |
| 제안 정책 검증 | `6 → 7` → 포털에서 확인 (Report-only, What If, 로그인 로그) → `C→2` |

---

## State 관리

작업 폴더의 `state.json`에 단계별 완료 시각, 연결 테넌트, 스크립트가 생성한 모든 객체 ID, 리포트 경로를 기록합니다. 스크립트를 종료했다가 다시 실행해도 이어서 진행할 수 있으며, 메뉴에 `[완료 yyyy-MM-dd HH:mm]`가 표시됩니다. Cleanup은 State 기록 **과** 이름 접두어(`CAOPT-…`) 검색에 **모두** 해당하는 객체만 삭제합니다.

## 안전장치

- **분석은 읽기 전용**이며 최소 권한만 사용합니다.
- 데모·제안 정책은 항상 **Report-only**(`enabledForReportingButNotEnforced`)로 생성 → 사용자 로그인에 영향 없음
- 데모 사용자는 **계정 사용 안 함**(`accountEnabled = false`) 상태로 생성
- 모든 삭제 작업은 대문자 **`YES`** 입력 후에만 실행
- 변경 전에는 메뉴 **3**(스냅샷 백업)을 먼저 실행하세요 — 롤백 기준이 됩니다.
- 리포트는 현재 구성에 대한 정적 분석입니다. 제안 정책을 **사용(On)**으로 전환하기 전에 반드시 Report-only, What If 도구, 로그인 로그로 검증하세요.

## 결과물 위치

```text
$HOME\CAOptimizer\
├─ Reports\     CA_DuplicateAnalysis_*.html, CA_TargetAnalysis_*.html,
│               CA_OptimizationProposal_*.html / .json
├─ Snapshots\   정책별 JSON, 전체 JSON, Named Location, 인증 강도
├─ CAOptimizer.log
└─ state.json
```

## 결과 확인 UI 경로

Microsoft Entra 관리 센터(entra.microsoft.com):

- **조건부 액세스 > 정책** — `CAOPT` 검색, 상태 *Report-only*
- **사용자 > 모든 사용자 / 그룹 > 모든 그룹** — `CAOPT-Demo` 검색
- **사용자 > 삭제된 사용자 / 그룹 > 삭제된 그룹** — Cleanup 확인
- **모니터링 및 상태 > 로그인 로그 > Report-only** 탭, **감사 로그**

## 데모 결과(랩)

| 항목 | 결과 |
|---|---|
| 분석 정책 | 데모 정책 10개 (Report-only) |
| 탐지 | 완전 중복 1, 포함 관계 6, 통합 후보 3 |
| 제안 | **10개 → 5개 (−50%)**: 삭제/대체 6개, 신규 병합 1개 |
| 교차 검증 | 대상 5개(사용자, 그룹 2, 시뮬레이션 키오스크, 사용자 × 키오스크) 모두 보안 제어 유지 |

## 버전 이력

| 버전 | 변경 사항 |
|---|---|
| 1.0.1 | 로그인 방식 선택 |
| 1.0.2 | 자체 디바이스 코드 로그인, 토큰 자동 갱신 |
| 1.0.3 | 제외 범위 정밀 판정, 검토 후보 |
| **1.0.4** | ① Zero Trust 기준선 범위 인식 판정(충족 / 부분 충족 / 미충족) · ② 메뉴 5 `사용자 \| 디바이스` 결합 로그인 시뮬레이션 |

## 참고

- 파일은 반드시 **UTF-8 with BOM**으로 저장된 상태를 유지하세요. 그렇지 않으면 Windows PowerShell 5.1에서 한글이 깨집니다.
- 멤버십은 현재 시점 기준으로 평가합니다(활성 역할 기준, PIM 적격 역할은 미포함).
- Microsoft 공식 제품이 아닙니다. 보증 없이 있는 그대로 제공되며, 운영 테넌트 적용 전 테스트 테넌트에서 먼저 검증하세요.

## 라이선스

MIT — `LICENSE` 파일 참조
