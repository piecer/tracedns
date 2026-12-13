# TraceDNS REST API v1

외부 프로그램과 AI는 `https://<public-origin>/api/v1`을 사용한다.
기존 UI의 `/config`, `/results` 등 비버전 경로는 그대로 동작하며 같은 설정,
관측 상태, 세션, RBAC, 감사 저장소를 공유한다. 별도 서버나 DB를 만들지 않는다.
외부 제어 범위는 관제 대상/설정/디코더/분석/계정이다. OS 명령 실행이나
모니터 프로세스 시작·중지 API는 제공하지 않는다.

- AI 작업 지침: 저장소 루트 `SKILL.md`
- Python 표준 라이브러리 클라이언트: `scripts/tracedns_api.py`
- 인증 후 API 탐색: `GET /api/v1` 또는 `GET /api/v1/`
- 인증 후 OpenAPI 3.1: `GET /api/v1/openapi.json`
- 오프라인 명세: `docs/openapi.json`
- 명세 재생성: `.venv/bin/python -m http_api.openapi > docs/openapi.json`

라우팅의 단일 기준은 `http_api/rest.py`이다. 명세는 이 allowlist에서 생성하며,
알 수 없는 v1 경로는 404, 지원하지 않는 메서드는 405로 거절한다.
기존 `/verify`는 501 미구현이므로 v1에 노출하지 않는다.
변경은 설정/관측의 기존 서비스로 전달하며 v1 전용 복제 상태를 만들지 않는다.
`PATCH /config`, `PATCH /settings`는 해당 POST와 같은 부분 객체 병합이다.
JSON Patch(RFC 6902) 문서가 아니며 `domains` 배열 자체는 전체 교체다.

## 배포와 인증

`docs/security/deployment.md`의 계정 bootstrap 및 HTTPS reverse proxy 절차를 따른다.
프록시는 공개 Host를 유지하고 `/api/v1` 접두사를 제거하지 않아야 한다.
TLS는 프록시에서 종료한다. 내장 HTTP 서버 포트만 인터넷에 공개하지 않는다.
CORS/익명 접근/장기 API 키/TraceDNS 로그인용 Bearer 인증을 추가하지 않았다. 브라우저 외부 프로그램도
기존의 세션 쿠키와 CSRF를 사용하며 클라이언트가 절차를 자동화한다.

직접 구현할 때의 순서(아래 경로는 모두 `/api/v1` 기준):

1. `GET /auth/csrf`: `Set-Cookie: td_pre=…`를 보관하고 JSON `csrf_token`을 읽는다.
2. `POST /auth/login`: `{"username":"…","password":"…"}` JSON 객체와
   `Cookie: td_pre=…`, `X-CSRF-Token`, `Origin: https://<public-origin>`을 전송한다.
3. 반환된 `td_session` 쿠키와 새 `csrf_token`을 보관한다. 요청 URL/로그/채팅에 넣지 않는다.
4. 이후 요청에 세션 쿠키를 전송한다. POST/PATCH/PUT/DELETE에는 같은 Origin과
   X-CSRF-Token을 보낸다. VT 조회가 켜진 GET 및 MISP GET도 CSRF가 필요하다.
5. `GET /auth/me`로 role, must_change_password, audit_available을 확인한다.
   비밀번호 변경이 필요하면 `/auth/password` 후 다시 로그인한다(기존 세션은 철회됨).
6. 끝나면 `POST /auth/logout`으로 현재 세션을 철회한다.

viewer는 저장된 정보만, operator는 대상 수정·강제 조회·분석을,
admin은 전체 설정·디코더·계정·전체 감사 작업을 수행한다. operator의 config 쓰기에는
`domains`, `revision`만 허용된다. admin이 아닌 사용자는 다른 사람의 job을 조회/취소할 수 없다.
단, 선택적 로컬 AI job은 admin을 포함해 원래 사용자와 로그인 세션이 모두 같아야 한다.
일반 GET(자동 갱신, AI 상태 조회, `/auth/me` 포함)은 유휴 시간을 갱신하지 않는다.
브라우저가 사용자 입력에 응답해 보내는 `GET /auth/me`의 `X-TraceDNS-Activity: 1`과
유효한 CSRF 토큰이 함께 있어야 활동 GET으로 처리한다. 쓰기 요청에도 유효한 CSRF가
필요하다. 절대 만료는 연장되지 않는다. 세션이 만료되면 다시 로그인한다.

`GET /healthz`는 버전 접두사 밖의 생존 확인 전용 경로다. 설정한 Host가 필요하며
인증 정보 없이 `{"status":"ok"}`만 제공한다. 저장소·관측·전송 준비 상태를 보증하지 않는다.
세션 만료·사용자 비활성화·권한 변경·감사 장애 차단은 기존 UI와 동일하다.
감사 action/target은 호환성을 위해 `post:/config` 같은 기존 정규화 경로를 사용한다.
PATCH도 이에 대응하는 POST로 기록된다. 응답 `X-Request-ID`로 요청을 추적한다.

## 클라이언트 사용

외부 AI에는 필요한 권한만 있는 전용 계정을 준비한다. 다음은 실행 예시이며 실제 URL과
사용자명은 운영자가 제공한다. 비밀번호는 secret manager로 `TRACEDNS_PASSWORD`에
주입하거나 사람이 실행할 때 숨김 프롬프트를 사용한다. 인수로 전달하지 않는다.

```bash
export TRACEDNS_BASE_URL=https://tracedns.example
export TRACEDNS_USERNAME=automation
python3 scripts/tracedns_api.py GET /
python3 scripts/tracedns_api.py GET '/results?aggregate=1'
python3 scripts/tracedns_api.py GET '/ips?include_vt=0&limit=100&offset=0'
python3 scripts/tracedns_api.py --json-file request.json PATCH /config
```

CLI는 한 번 로그인해 한 요청을 수행하고 로그아웃한다. 빈번한 polling/다단계 수정은
아래처럼 같은 Python 세션을 재사용한다. 변경 후 GET 확인은 호출자의 책임이다.

```python
import os
from scripts.tracedns_api import TraceDNSClient

with TraceDNSClient(os.environ['TRACEDNS_BASE_URL']) as api:
    user = api.login(os.environ['TRACEDNS_USERNAME'], os.environ['TRACEDNS_PASSWORD'])
    cfg = api.request('GET', '/config')
    # 실제 변경은 사용자 요청에 따라 cfg['domains'] 전체를 보존·편집한 뒤 수행한다.
    results = api.request('GET', '/results', params={'aggregate': '1'})
    history = api.request('GET', '/history', params={'domain': 'example.org'})
```

라이브러리는 JSON 응답 또는 JSONL 문자열을 반환한다. HTTP 실패는 `APIError`의
`status`, `request_id`로 구별한다. 성공 JSON의 `error`, job `status`, coverage도 확인한다.
응답이 성공한 뒤 로그아웃만 실패해도 CLI는 성공으로 표시하지 않으므로, 실패 시 쓰기를
무조건 재전송하지 않는다. 보호된 요청과 로그아웃은 각각 서버 감사를 남긴다.

클라이언트는 TLS 검증을 끄지 않으며 리다이렉트, 환경변수 HTTP proxy, 자동 재시도를
사용하지 않는다. 사설 CA는 `TRACEDNS_CA_FILE`/`ca_file`로 지정한다.
기본 요청 제한은 30초/응답 16 MiB, 라이브러리 `max_response_bytes` 상한은 64 MiB다.
로그인 응답 본문 처리에 실패해도 수신된 세션 쿠키가 있으면 CSRF 재조회와 로그아웃으로
철회를 시도한다. 이 정리 요청의 응답은 별도 16 KiB로 제한한다. 철회를 확인할 수 없으면
원래 오류를 유지하면서 stderr에 경고하므로 필요 시 계정의 세션 목록에서 철회한다.
로컬 개발만 `--allow-loopback-http` 또는 `allow_loopback_http=True`로 HTTP를 허용한다.
서버가 LAN plaintext 모드여도 이 클라이언트는 원격 HTTP를 허용하지 않는다.

## 선택적 AI 보조

기본 비활성화된 실험적 기능이다. 네이티브 Ollama와 OpenAI-compatible을 지원하며
관리자는 AI provider 설정 UI에서 URL·모델·발신 Bearer 키를 저장할 수 있다.
현재 검증 상태, 프로필·개인정보 제한 및 복구는 [LOCAL_AI.md](LOCAL_AI.md)를 따른다.
Job 요청은 임의 프롬프트·모델·URL override를 받지 않으며 원래 판정·점수·관찰 범위를
수정하지 않는다. 발신 Bearer는 위의 웹 세션/CSRF 인증과 별개다.

| Method | `/api/v1` 아래 경로 | 의미 |
|---|---|---|
| GET / POST | `/ai/settings` | admin 전용 공개 설정 조회 / 글로벌 revision CAS를 통한 실시간 저장 |
| GET | `/ai/status` | 로컬 접수 가능 상태, 해당 사용자·세션의 active handle; 추론 없음 |
| POST | `/ai/jobs` | `decoder_suggest`, `relationship_pair`, `delivery` 중 하나의 명시적 요청; 202는 접수 |
| GET | `/ai/jobs/{job_id}` | 해당 세션의 상태와 감사 완료 결과 |
| POST | `/ai/jobs/{job_id}/cancel` | 빈 JSON 객체; 취소 요청과 실제 확인을 구분 |

설정 요청은 `revision`, 비어 있지 않은 `settings`, 선택적 `clear_fields:["api_key"]`를
사용한다. 키는 write-only이며 응답에는 `configured.api_key`만 있다. 빈 키 유지와
제공자·정확한 Base URL·정책 변경의 명시적 교체/삭제 규칙을 지켜야 한다.
400은 잘못된 요청, 409 `config_revision_conflict`는 오래된 리비전이다. 정상 응답도
`runtime.applied=false`이면 저장과 로컬 적용이 다르다. 저장은 연결 검사·추론이 아니며
실패하거나 잃어버린 응답을 rollback으로 단정하거나 POST를 자동 재시도하지 않는다.
설정 요청/응답은 각 16 KiB로 제한한다. 기존 `/settings`는 알림 설정 전용으로 유지한다.

저장 콜백 오류 뒤에는 재쓰기 없이 정확한 파일 바이트로 결과를 확인한다. 새 후보와
일치하면 커밋된 리비전을 적용하고, 이전 바이트가 그대로면 `config_save_failed`를
반환한다. 결과를 증명할 수 없으면 503 `config_storage_unavailable`로 설정 GET과
이후 설정 변경을 거절하며 이전 AI의 접수·결과 공개를 차단한다. 이는 rollback이나
전원 장애 내구성 보장이 아니다. 파일을 오프라인으로 점검한 뒤 소유자를 재구성해야
하며, 재시작도 제공자 격리를 해제하지 않는다. 정리 콜백의 지속 실패는 설정 저장으로
초기화되지 않고 runtime unavailable 및 미완료 shutdown으로 남는다.

디코더는 admin, 관계 pair·캐시 진단 설명은 operator/admin이다. 다른 세션이나
사용자에게는 admin이라도 job을 노출하지 않는다. `created_at`, `deadline_at`은
Unix 정수 밀리초이며 `completed`와 `audit_status=success`를 모두 확인해야 한다.
종료 감사가 pending이면 result는 null이고 active handle이 남을 수 있다.
HTTP 200 job body의 `audit_unavailable`도 실패다. 오류는 고정된 `error`, `code`,
`request_id` 필드이며 모델/제공자의 원문 오류를 반사하지 않는다.

16 KiB 요청, 8 KiB 모델 투영, 전체 32 KiB job 응답은 서로 다른 한도다. 기본
120초 기한에는 대기와 검증이 포함된다. 종료가 확인되지 않은 추론은 재시작 후에도
새 실행을 차단하며 자동 재시도하지 않는다. 전체 이력·MISP 기반 결과 설명은 v1
범위가 아니다. 자세한 입력과 닫힌 schema는 OpenAPI 및 해당 기능 안내를 참고한다.

## Polygon RPC 설정 추적

`RPC` 대상은 `{"name":"Polygon config","type":"RPC","rpc_profile":"polygon_aes_gcm_v1"}`
형식으로 기존 `/config`에 등록한다. name은 DNS 이름이 아닌 표시명이며 profile 생략 시
같은 기본값을 사용한다. 명시적 null/알 수 없는 profile/임의 RPC URL은 거절한다.
`/domain-precheck`에는 `name` 대신 `domain`을 보내며 등록은 별도다. 네 공개 Polygon
RPC를 순서대로 읽고 인증된 C2가 있는 첫 응답을 채택한다. 기존 `/resolve`를 사용할 수
있으며 RPC 대상에는 DNS servers가 없어도 된다. 반환된 C2에는 접속하지 않는다.

`values`는 원본 ABI, `decoded_ips`는 C2 IP만, `decoded_endpoints`는 IP:port,
`rpc_record`는 인증된 평문·보조 역할·조회 식별정보를 보존한다. 실패는 빈 성공 결과가
아니며 마지막 인증 관측을 유지한다. `/results`의
`domain_meta[storage_name].rpc_observation`으로 최근 시도의 성공/실패를 구분한다.
RPC precheck는 `include_vt` 요청값과 무관하게 VT 및 디코더 탐색을 끈다.
35초 논리 조회 한도를 고려해 외부 API 클라이언트의 요청 timeout을 충분히 설정한다.
계약·제한·예제는 [RPC_TRACKING.md](RPC_TRACKING.md)를 참고한다.

## 저장된 대상 IP 재전송

Admin 전용 `POST /api/v1/delivery-resend/preview`는 정확히
`{target, channels, revision}`만 받고, `POST /api/v1/delivery-resend`는
`{request_id}`만 받는다. 같은 legacy 경로도 지원한다. `target`은 저장된 대상의
canonical configuration identity이며 화면의 편집 중 이름이나 storage label이 아니다.
최초 body 읽기부터 4096바이트 이하, 중복/추가 JSON 필드 금지, 기존 세션·CSRF·Origin·
사전 감사 적용이다. 미리보기는 저장된 관리 IP 전체(최대 256개)를 보여 주며 외부 조회나
전송을 하지 않는다. 확인 202는 durable queue 접수이지 전달 완료가 아니다.
불명확한 응답 후 자동 재시도하거나 새 preview를 안전한 재시도로 간주하지 않는다.
상태 코드, 고정 reason, TTL/cooldown, 감사 상관관계는 [DELIVERY_RESEND.md](DELIVERY_RESEND.md)를 참고한다.

## 실제 Teams 테스트

Admin만 `POST /api/v1/teams/test` (동일한 legacy 경로: `/teams/test`)를 호출할 수 있다.
저장·적용된 설정의 revision만 `{"revision": 7}`로 보내며 draft webhook/message는
허용하지 않는다. 실제 외부 전송이므로 명시적 사용자 동작만 사용하고 자동 재시도하지 않는다.
성공 200은 provider 수락이지 사람의 확인이 아니다. 502는 실패/전달 여부 불명,
429는 진행 중/cooldown, 409는 설정 재확인 필요, 503은 runtime 사용 불가다.
Timeout/transport error 후에는 전송됐을 수도 있으므로 Teams를 확인한다.
상세 계약·폐쇄 응답 스키마·UI 안내는 `docs/TEAMS_TEST.md`를 참고한다.

## 엔드포인트

모두 `/api/v1` 상대 경로. 세부 요청/응답/권한 조건은 OpenAPI의 description과 schema 참고.

| 목적 | 메서드·경로 | 주요 입력 / 주의 |
|---|---|---|
| API 탐색 | GET `/`, `/openapi.json` | 인증 필요 |
| 설정 조회/수정 | GET/POST/PATCH `/config` | 쓰기 revision 필수, domains 전체 교체 |
| 연동 설정 | GET/POST/PATCH `/settings` | admin, alerts + revision |
| 대상 IP 재전송 미리보기 | POST `/delivery-resend/preview` | admin, canonical target + selected channels + revision |
| 대상 IP 재전송 확인 | POST `/delivery-resend` | admin, preview request_id만; 202 queued ≠ delivered |
| 관측 결과 | GET `/results` | aggregate=1, include_raw=0/1 |
| 대상 상태 | GET `/domains` | domains 배열, resolving은 과거 관측 기반 힌트 |
| 도메인 이력 | GET `/history` | domain: 정확한 storage name, URL 인코딩 |
| IP 목록 | GET `/ips` | limit 1–5000(기본 500), offset, since, include_vt, vt_budget, vt_workers |
| IP 역조회 | GET `/ip`, POST `/ip` | GET ip query: 현재+이력, POST ip body: 현재만 |
| 도메인 그룹 분석 | GET `/domain-analysis` | include_vt 기본 1, 저장정보만 보려면 0 |
| 강제 조회 | POST `/resolve` | domains 목록 또는 domain(A 단축), 설정된 서버/대상만 |
| TXT 샘플 분석 | POST `/analyze` | domain + txt 또는 sample; 로컬 디코딩 |
| 등록 전 조회 | POST `/domain-precheck` | domain, type, 디코더 옵션, include_vt |
| 등록 전 VT 보강 시작 | POST `/domain-precheck/vt-jobs` | operator/admin, ips + budget + workers; 202는 수락 |
| 등록 전 VT 보강 상태 | GET `/domain-precheck/vt-jobs/{job_id}` | 생성한 사용자와 동일 세션만 조회 |
| 등록 전 VT 보강 중단 | POST `/domain-precheck/vt-jobs/{job_id}/cancel` | 빈 객체; 실행 중인 실제 호출의 종료와는 별개 |
| IP 목록 분석 | POST `/ip-list-analysis` | ips 문자열/배열 또는 attributes; include_vt |
| IP 관계 분석 | POST `/ip-relationship-jobs` | ips, include_vt, vt_budget, top_pairs, min_score 등 |
| 분석 상태/결과 | GET `/ip-relationship-jobs/{job_id}` | result=1로 결과 포함 |
| 분석 취소 | POST `/ip-relationship-jobs/{job_id}/cancel` | 빈 객체; running이면 보통 409 |
| 동기 분석 호환 | POST `/ip-relationship-analysis` | 긴 요청 대신 비동기 권장; misp_event_id 연동은 jobs에서 사용 |
| 디코더 카탈로그 | GET `/decoders` | 내장 이름 및 custom/custom_a/custom_all 정의 + 전역 revision |
| DSL 허용 연산 | GET `/decoders/custom` | allowed_ops, decoder_types |
| 디코더 변경 | POST/PUT/DELETE `/decoders/custom` | admin, revision/name/decoder_type/steps; DELETE는 steps 불필요 |
| 디코더 미리보기 | POST `/decoders/custom/preview` | admin, steps/sample/decoder_type |
| MISP 검색 | GET/POST `/misp/search` | value, 외부 조회 |
| MISP 이벤트 IP | POST `/misp/event-ips` | event_id, 외부 조회 |
| 알림 전달 상태 | GET `/delivery-health` | admin/operator, 로컬 캐시만 읽음, 최대 4 KiB, 아래 의미 참조 |
| 알림 전달 진단 | GET `/delivery-diagnostics` | admin/operator, 별도 읽기 전용 캐시, 최대 32 KiB; [진단 의미/운영 확인](DELIVERY_DIAGNOSTICS.md) |
| 내 정보 | GET `/auth/me`, `/auth/activity`, `/auth/sessions` | 감사 결과는 events,total,limit,offset |
| 내 계정 작업 | POST `/auth/password`, `/auth/logout`, `/auth/sessions/revoke` | revoke에서 session_id 생략 시 자신의 모든 세션 철회 |
| 계정 관리 | GET/POST `/admin/users` | admin, 생성 시 username/password/role |
| 사용자 변경 | POST `/admin/users/{user_id}/update`, `/reset`, `/revoke` | role/active 변경, 비밀번호 재설정, 전체 세션 철회 |
| 감사 조회/출력 | GET `/admin/audit`, POST `/admin/audit/export` | admin; export는 한 페이지의 JSONL |

### Domain Verify의 단계별 VT 보강

새 화면은 `/domain-precheck`에 `vt_mode:"prepare"`를 보내 DNS·디코딩 결과부터 표시한다.
이 요청은 VT 호출이나 작업 생성을 하지 않는다. `can_add`, 원래 관측과 `domain_object`는
VT 완료와 독립적이며, VT 대기 중에도 사용자가 확인 후 등록할 수 있다.
`timings`는 `dns_ms`, `analysis_ms`, `total_ms`다. 준비된 `vt_plan`이 없는 응답에는
화면이 임의의 VT 작업을 추가하지 않는다. `include_vt:false`와 DHT/RPC에는 보강이 없다.

`vt_plan.status=ready`이면 `ips`, `budget`, `workers`만 VT 작업에 제출한다.
선택 IP와 디코더 후보의 전체 IP를 합쳐 중복 제거하며, 샘플 미리보기만으로 평가하지 않는다.
준비 한도 초과는 `unavailable/plan_limit`으로 표시하고 DNS 결과는 보존한다.
작업 요청은 128 KiB, 원본 IP 항목 5,000개 이하이고 추가 필드는 거절한다.
budget은 0–5,000, workers는 1–32지만 실제 공유 실행은 최대 4개다.
동일 작업 내 재시도는 없고, 실패 IP에는 작업 간 30초의 제한된 cooldown이 있다.

작업은 최대 8개를 보관하고 논리적 기한은 20초다. `completed`와 `partial`을 구분하며
`counts`의 `completed`는 보고서 성공 수, `failed`는 처리했지만 얻지 못한 수,
`omitted`는 예산 제외, `pending`은 아직 결과가 없는 선택 IP 수다.
`attempted`에는 캐시·cooldown 판정도 포함되므로 실제 외부 HTTP 호출 수로 해석하지 않는다.
`running`은 실제 실행 중인 호출 수다. 기한/취소 후에도 이미 시작된 호출은 남을 수 있으며,
종료할 때까지 실행 슬롯을 유지하고 늦은 결과로 논리적 종료 상태를 되살리지 않는다.
`cancellation_complete:false`는 실제 호출이 아직 배출 중일 수 있음을 뜻한다.
취소는 이미 완료된 결과를 취소 상태로 바꾸지 않는다.

작업 소유자가 보관하는 축약 보고서의 JSON 예산은 작업당 1 MiB, 전체 4 MiB다.
이는 기존 VT 캐시나 전체 프로세스 메모리의 상한이 아니다. 종료 작업은 실제 호출까지
모두 반환한 시점부터 120초 후 만료되며, 아직 실행 중인 작업은 제거하지 않는다.
용량 확보를 위해 더 일찍 제거될 수도 있다. 404는 만료·미존재·다른 세션일 수 있고
빈 성공으로 취급하면 안 된다. `/api/v1` 별칭에도 동일한 권한·CSRF·감사 규칙이 적용된다.
화면의 Clear·입력 변경·탭 이탈은 기존 VT 표시 소유권을 폐기하고 가능한 경우 한 번 취소한다.
실패·부분 결과를 정상 0점으로 표시하지 않으며, 정상 0/0 보고서는 실제 결과로 표시한다.

`vt_mode`를 생략하거나 `inline`으로 지정한 기존 API는 호환 동작을 유지한다.
이 경로의 기존 예산은 후보 분석에만 적용되므로 새 작업의 전체 예산·기한과 혼동하지 않는다.
새 deadline 조회는 메모리 캐시를 갱신하되 파일 저장은 지연한다. 기존 명시적 flush,
legacy 조회의 flush, batch 종료 또는 정상 프로세스 종료가 dirty 항목을 저장한다.
파일 잠금·쓰기·fsync는 메모리 캐시 잠금 밖에서 실행하므로 다른 IP의 캐시 읽기를 막지 않는다.
DNS 해석·파일 시스템 호출을 강제로 중단한다는 보장은 아니다.

MISP 검색은 TLS 인증서 검증을 사용하며 자동 리디렉션을 따르지 않는다.
상위 서버의 비-2xx 응답, 연결/TLS 오류, JSON 파싱 오류는 500 오류 응답이며,
상위 응답 본문·연결 예외·설정 URL·검색값을 오류 진단에 노출하지 않는다.
정상 검색 결과의 query/attributes는 기존 계약대로 반환한다.

MISP 사설 CA는 `alerts.misp_ca_bundle`에 서버 로컬의 절대 PEM 파일 경로로 지정한다.
설정 저장 전에 파일 크기(최대 2 MiB)와 CA 파싱을 검증하며, 잘못된 값은 설정/리비전을
변경하지 않고 400으로 거부한다. 미지정은 기본 인증서 검증이며 `false`로 끌 수 없다.
경로는 설정/구성 응답에서 비공개이고 `configured.misp_ca_bundle`로 설정 여부만 표시한다.
빈 문자열 저장은 기존 경로를 보존한다. 기본 신뢰 저장소로 돌아가려면 settings 요청의
`clear_fields`에 `misp_ca_bundle`을 넣는다. 검색은 전달 어댑터와 동일한 CA 검증 함수를
사용한다. 저장 후 파일이 없어지거나 유효하지 않으면 검색은 외부 요청 없이 실패하며,
검증을 끈 재시도는 하지 않는다. 테스트의 전송 인자 검증은 실제 사설 CA TLS 연결 검증과 다르다.

`/delivery-health`와 `/api/v1/delivery-health`는 같은 닫힌 응답 스키마를 사용한다.
HTTP 200은 상태 조회 성공일 뿐 알림 전달 성공이 아니다. `observation_policy=continue`는
알림 수용 한도와 무관하게 관측을 계속한다는 정책이다. `missed_total`은 저장된 미수용
목적지별 알림 항목 수, `missed_unpersisted`는 아직 저장하지 못한 알려진 증가분이다.
`accounting_complete=false`이면 이 수치는 하한이며 누락이 없다는 뜻이 아니다.
`failed_total`은 수용 후 최종 실패한 항목, `acked_total`은 목적지 ACK를 확인한 항목이다.
저장소 장애라도 유효한 캐시가 있으면 degraded 상태를 반환하며, 소유자가 없거나
캐시 계약이 깨졌으면 503으로 응답한다. 내부 식별자·주소·IOC·예외 문구는 노출하지 않는다.
현재 단계의 HTTP 경계 검증과 실제 outbox/bootstrap 연결 완료 여부는
`archive/ARCHITECTURE_HARDENING_PLAN.md` 및 `DELIVERY_CONTRACT.md`의 수락 상태를 구분해 확인한다.

### Opt-in delivery progress

`?progress=1` selects closed progress version 1 on either delivery-health alias;
omitting it preserves the exact legacy keys. Invalid/duplicate selectors return
400. The 4096-byte cap and admin/operator authorization are unchanged. See
`DELIVERY_PROGRESS.md` for monotonic stall/age semantics, source uncertainty,
per-target rebaseline versus absence readiness, and legacy UI compatibility.

## 웹 화면의 비동기 VT 조회

`/ips`와 `/domain-analysis`는 `vt_mode=background`를 선택할 수 있다.
생략 또는 `sync`는 기존의 동기 API 동작을 유지한다. 웹의 자동 갱신은
background 모드를 사용하여 외부 VT 통신/캐시 파일 저장을 기다리지 않는다.
응답에는 현재 준비된 VT 정보와 `enrichment` 상태가 포함되며, HTTP 200은
모든 외부 조회의 완료를 뜻하지 않는다. 다음 갱신에서 완료된 정보가 나타난다.
`include_vt=0`은 background 모드에서도 외부 조회를 등록하지 않는다.
`include_vt=1`은 기존과 동일하게 operator/admin, CSRF, 감사 기록이 필요하다.
VT 작업의 실행/대기/보관에는 상한이 있으며 한도 초과 항목은 다음 요청에서
다시 시도할 수 있다. 캐시 조회 전용 경로도 파일 I/O 락을 기다리지 않는다.

## 준비된 조회 스냅샷과 페이지/버전

`GET /results`, `/ips`, `/domain-analysis` 및 해당 `/api/v1` 경로에서
`read_mode=background`를 지정하면 요청 스레드는 준비된 메모리 데이터만 읽는다.
생략 시 기존 동기 API 계약을 유지한다. 별도의 단일 생성기가 관측/설정 버전을
1초 간격으로 확인한다. 최초 준비 전에는 202와 `snapshot.ready=false`를 반환한다.
이는 빈 결과가 아니다. 생성 지연/실패 시 이전 정상 결과의 `snapshot.stale`,
`status`, `generated_at`, `source_version`, `error_code`를 확인해야 한다.
스냅샷은 요청 순간의 최신 원본과 일치한다는 보장이 아닌 주기적 조회용 데이터다.

- `limit` 기본 100, 최대 200; `offset` 기본 0. 전체 응답 UTF-8 JSON 본문 상한은
  1 MiB이며 바이트 예산 때문에 실제 페이지가 더 작을 수 있다.
- `page`에는 `offset`, `limit`, `displayed`, `total`, `next_offset`,
  `previous_offset`, `unit`이 있다. 다음 위치는 직접 계산하지 말고 `next_offset`을
  따른다. `null`이면 끝이다. 페이지 이동 사이에 새 스냅샷이 게시될 수 있으므로
  여러 페이지가 하나의 고정 시점 내보내기를 구성한다고 가정하지 않는다.
- Status는 도메인 단위, IP 목록은 IP 단위다. Domain Analysis는 IP 역할 행 단위이며
  IP 없는 도메인은 한 단위다. 하나의 도메인이 여러 페이지에 걸칠 수 있다.
  `ip_rows_total`, `ip_rows_offset`, `ip_rows_truncated`가 범위를 나타낸다.
  이 모드의 `resolved_ips`, `decoded_ips`, AS 요약은 해당 페이지의 부분 집합이다.
  `resolving` 등 도메인 상태는 전체 관측 기준이다.
- `q`는 Status/Domain Analysis의 도메인 부분 문자열 검색(최대 253자)이다.
  `/ips?valid_only=1`은 유효 IP를 먼저 선택하고 페이지를 나눈다.
- 같은 질의에 이전 `view_version`을 `if_version`으로 보내면 내용이 같을 때
  `unchanged=true`와 상태/페이지 메타데이터만 받는다. 이전 표 데이터를 유지한다.
  토큰은 사용자에게 허용된 정제 응답에 기반하며 인증/RBAC/CSRF 검사는 생략되지 않는다.
- 한 항목조차 바이트 상한에 들어가지 않으면 성공 헤더 전 422를 반환한다.
  자동 동기 재조회는 하지 않는다. 사용자가 명시적으로 기존 동기 JSON 내보내기를
  선택할 수 있다. 원본 관측/이력은 페이지 축소나 표시 제한 때문에 삭제하지 않는다.

조회 스냅샷은 JSON 기준 최대 32 MiB의 마지막 정상 게시본 하나를 보관하며,
생성 중 입력/후보와 진행 중 응답이 이전 참조를 일시 보유할 수 있다. 이는 프로세스
전체 메모리 상한이 아니다. 실행 중 VT/생성 작업은 강제로 종료할 수 없으며,
서버는 새 작업을 중단하고 공유 1초 배수 예산 뒤에도 남은 실행을 사실대로 보고한다.

## 안전한 대상 수정

`GET /config`의 최신 revision과 전체 domains를 읽고 원하는 항목만 편집한다.
ENS의 name/text-key/node/resolver, SNS의 record key, DHT의 표시 라벨/public key 등 식별자를 보존한다.
`PATCH /config` 응답의 revision/config 및 후속 GET 결과를 확인한다.

```json
{"revision": 3, "domains": [{"name": "example.org", "type": "A"}]}
```

위 예시는 실제 서버의 revision/list가 아니다. 그대로 전송하면 다른 항목을 삭제할 수 있다.
목록에서 빠진 대상은 활성 이력 JSON도 삭제되므로 반드시 사용자 승인된 전체 목록으로 구성한다.
장기 IP 집계와 격리된 원본은 유지된다. [보존과 복구](security/deployment.md#history)를 참고한다.
409이면 다시 읽고 변경 의도를 병합한다. 무조건 재시도하는 last-write-wins 로직은 금지한다.
Secret 응답은 빈 문자열 + configured 플래그다. 빈 쓰기는 기존 값을 보존하며,
명시적 `clear_fields`만 비운다. 등록/변경 메타데이터는 서버가 관리한다.

### ENS 이름 정규화

ENS 이름은 조회 node 계산 시 ENSIP-15/Unicode 17 규칙으로 정규화한다.
설치에는 `requirements-ens.txt`를 사용하며, `ens-normalize==3.0.10`과
Web3 호환성을 검증한 `pyunormalize==17.0.0`이 포함된다. 기본 설치에는
이 선택 의존성이 추가되지 않는다.

앞뒤 공백만 제거하며 빈 레이블·허용되지 않는 혼합 문자·끝의 점은 수정하지 않고
거절한다. HTTP precheck와 CLI도 같은 조회 경계를 사용한다. 이름 오류는 RPC 연결 전에
`namehash_failed`로 보고된다. precheck에서는 `by_server`의 오류와 `can_add=false`를
확인한다. 올바른 명시적 `ens_node`는 이름 정규화를 우회하므로 표시명은 별도다.
의존성 누락은 기존 `dependency_missing` 오류로 유지된다.

정규화는 해시 계산에만 적용된다. 설정된 이름·디코더 식별자·history 키를 마이그레이션하지
않으며, 저장된 서로 다른 표기가 같은 ENS node로 해석될 수 있다. 일반 DNS/SNS의 기존
끝 점 처리에는 영향을 주지 않는다.

## 비동기 완료 판단

### DHT 대상

`type="DHT"`, `name=<표시 라벨>`, `dht_public_key=<정확히 64 hex>` 및 선택적
`dht_options`를 사용한다. DNS 서버·ENS RPC·SNS 프록시는 필요하지 않다.
precheck에서는 `name` 대신 `domain`으로 라벨을 전달하며, `can_add=true`와 실제
서명 레코드 발견은 별개다. DHT precheck는 VT/디코더 후보 탐색을 실행하지 않는다.
강제 조회는 전체 typed target을 `domains`에 전달한다. A 단축 필드 `domain`은 사용하지 않는다.
seq는 JSON 숫자가 아닌 정규 십진 문자열이다. 마지막 확인된 IP와 최신 시도 상태를
`dht_record` 및 `domain_meta.*.dht_observation`으로 구분한다. 실패·오래된 seq·동일 seq 충돌은
기존 IP 삭제가 아니며, 아직 레코드가 없는 대상도 prepared results 페이지에 포함된다.
전체 설정/상태/자원 제한과 검증 범위는 [DHT 안내](DHT_TRACKING.md)를 참조한다.

### 비동기 작업

관계 분석 생성은 202와 `{"status":"queued","job_id":"…"}`를 반환한다.
상태 GET은 200이어도 실패/진행 중일 수 있다. 1–2초 간격, 제한된 총 시간으로 polling하고
completed에서 result=1로 결과를 가져온다. failed/cancelled/error/audit_status도 확인한다.
결과 게시와 감사 저장은 별도 완료 단계이므로 completed에서도 audit_status=pending일 수 있다.
감사 저장 확인이 필요하면 같은 총 시간 제한 안에서 recorded 또는 failed까지 확인한다.
작업 결과는 메모리 기반이며 재시작/만료/용량 정책으로 사라진다. 404는 완료의 증거가 아니다.
취소는 future.cancel 기반이다. 실행 중이거나 이미 끝났으면 cancelled=false와 409다.

강제 DNS 조회는 HTTP 200 `requested=true`와 job_id를 반환하지만 완료된 것이 아니다.
`GET /auth/activity?action=force.resolve&target=<job_id>`에서 started → completed/failure를
확인하고 관측 결과의 값/시간을 함께 읽는다. completed는 처리 루프가 끝났다는 의미이며
모든 DNS 서버가 성공했다는 뜻은 아니다. 서버 재시작 후 미완료 intent는 unknown일 수 있다.
관계 job 조회 URL에 force-resolve job_id를 넣지 않는다.

VT 기본값은 `/ips`만 off, `/domain-analysis`·precheck·IP 분석은 on이다.
외부 전송을 허용하지 않았으면 `include_vt=false`(JSON) 또는 `0`(query)를 명시한다.
`misp_event_id`는 별도 외부 조회다. 강제 조회와 정상 모니터링은 설정된 Teams/MISP
알림/갱신을 실행할 수 있다. 원시 관측과 AI 추론은 분리해 보고한다.

## 페이지·제한·오류

- `/ips`: `ips_total_count`, `ips_displayed_count`, `ips_offset`, `ips_limit`, `ips_truncated`.
  offset을 반환된 행 수만큼 증가시키며 수집한다. 일관된 snapshot cursor는 아니므로
  수집 중 변화를 감안해 IP를 중복 제거하고 누락 가능성을 보고한다. `since`는 상대 초다.
- 감사: `limit` 1–1000(기본 50), `offset` 0–10000000. since/until은 UTC epoch 초.
  export는 application/x-ndjson이며 X-Total-Count/X-Next-Offset으로 다음 페이지를 요청한다.
  Python 클라이언트에서는 각 요청 직후 `api.response_headers`에서 이 헤더를 읽는다.
  다음 요청/로그아웃 전에 값을 복사한다. 이 속성은 쿠키 헤더를 노출하지 않는다.
  CLI는 JSONL 본문만 출력하므로 여러 export 페이지에는 Python 세션을 사용한다.
- 관계 분석: IP 토큰 20000개, 유효한 고유 IP 10000개 상한. worker/queue/result 예산 및
  축약 메타데이터는 실제 응답을 확인한다. 큰 결과는 자동 축약을 완전 분석으로 해석하지 않는다.
- body: 일반 기본 5 MiB(`TRACEDNS_MAX_BODY_BYTES`, 최대 64 MiB), auth/admin은 16 KiB.
- 400 잘못된 입력, 401 세션 없음/만료, 403 RBAC/Host/Origin/CSRF/비밀번호 변경 필요,
  404 경로/작업 없음, 405 메서드 불가, 409 revision 충돌 또는 취소 불가,
  413 body 초과, 429 로그인/큐 제한, 5xx 서비스/감사 장애.
- 일반 오류는 JSON error, 경계 오류에는 request_id가 포함된다. body 크기/프레이밍 오류는
  text/plain, HTTP worker 포화 503은 빈 body일 수 있다. 모두 JSON이라고 가정하지 않는다.
- idempotency-key 지원 없음. timeout/5xx 후 변경 또는 enqueue가 되었을 수 있으므로
  설정/감사를 먼저 조회한다. 무조건 재전송하지 않는다.

## 설정과 디코더의 직렬화된 커밋

`/config`, `/settings`, 디코더 POST/PUT/DELETE는 legacy와 `/api/v1`에서 동일한
전역 revision을 사용한다. 인증된 쓰기는 로드한 문서의 **정수 revision**을 전달해야 한다.
누락·문자열·boolean·이전 revision은 409이며 현재 revision을 반환한다. 미리보기는
revision 없이 실행할 수 있고 설정을 변경하지 않는다.

`GET /decoders`는 정의와 이름, revision을 일관된 스냅샷으로 반환한다.
POST는 같은 종류의 이름 충돌을 400으로 거부하고 PUT은 upsert를 유지한다.
설정된 대상이 참조하는 커스텀 디코더는 삭제할 수 없다(400). 전체 `/config` 쓰기로
대상과 디코더를 함께 제거하는 것은 가능하다. 같은 이름을 TXT와 A에 각각 사용할 수 있다.

커스텀 정의는 내장 디코더를 제외하고 **TXT/A 각각 최대 256개**다. 전체 설정 저장,
누적 POST/PUT 및 시작 시 초기화에 같은 상한을 적용하며, 두 목록의 타입·개수를
모든 멤버 컴파일 전에 검사한다. 초과하면 등록/저장하지 않는다. 한도에서 기존 정의
교체·삭제는 가능하다. 기존 파일에 초과분이 있다면 초기화가 거부되며 자동 삭제하지 않는다.

신규·변경 입력은 `decoder_validation.py`의 연산/방식별 필드·타입·값 검증을 받는다.
알 수 없는 옵션이나 잘못된 숫자를 무시하거나 기본값으로 대체하지 않고 400으로 거부한다.
잘못된 preview/precheck는 디코더 실행·외부 조회 전에 거부하며 빈 sample도 예외가 아니다.

- TXT/A steps는 1~12개, 값의 문자열 길이 합계는 최대 2000자다. `regex`는
  `pattern`(최대 300자·안전성 검사)과 유효한 `group`, `xor_hex`는 `key`(최대 128자)를
  받는다. A의 `xor32_ipv4`는 `key`/`key_hex`를 지원하고 둘 다 검증한다.
  `base64`, `urlsafe_b64`, `extract_ip_prefix`, `ascii`에는 추가 필드가 없다.
- ENS/SNS는 선택 방식에 맞는 옵션만 허용한다. `ipv6_5to8_xor`는 `xor_byte`,
  `ROL3210_decode`/`betavpn_network_full`은 `key_u32`/`segment`, `ipv6_last4_xor32`는
  `key_u32`/`plain_ipv4`, `sha256_hmac_xor`는 필수 `key_hex`와 선택적 `marker`를 받는다.
  `none`, `ipv4_literals`, `legacy_doc_sample`에는 방식별 옵션이 없다.
  `suffix_is_port`는 ENS의 비인증 legacy endpoint 방식에만 허용한다.
  지원하던 정상적인 정수/문자열 키 표기와 boolean 별칭은 유지하며 범위를 벗어난 값은 거부한다.
  옵션 객체·JSON 객체 문자열과 비어 있는 폼의 기본값 표기를 지원한다.

이 규칙은 기존 데이터의 자동 마이그레이션이 아니다. 같은 대상 identity·유효 decoder
method·원본 옵션 값(타입 포함), 또는 같은 이름·TXT/A 종류·steps가 그대로인 경우
전체 폼 no-op 저장과 무관한 설정 변경에서 기존 opaque 필드를 보존한다. `true`와 `1`은
동일한 값으로 취급하지 않는다. 기존 custom 정의에도 종전 크기·regex 안전성·컴파일 검사와
256개 상한은 적용한다. 저장 파일의 ENS/SNS 옵션은 다시 해석하거나 재작성하지 않는다.
대상/방식/옵션 또는 custom 이름/종류/steps를 바꾸면 신규 검증을 통과해야 한다.
새 SNS 입력은 `sns_decode`/`sns_options`를 사용한다. 기존 `ens_*` fallback은
정확히 변경 없이 유지할 때만 보존한다. preview/precheck에는 이러한 예외가 없다.
OpenAPI의 유연한 legacy 필드 표기는 신규 입력이 자유 형식이라는 뜻이 아니며,
현재 저장 상태와 비교하는 예외 및 실제 키 해석은 서버 검증이 최종 판단한다.

예시(실제 로드한 revision으로 대체):

```json
{"revision": 7, "name": "example_decoder", "decoder_type": "TXT", "steps": [{"op": "ascii"}]}
```

DELETE는 `revision`, `name`, 선택적 `decoder_type`만 필요하다. 성공 응답은 기존
`registered`/`updated`/`removed` 필드와 함께 `revision`, `catalog`, `warnings`를 반환한다.
UI는 이 커밋된 catalog를 사용하며 성공 후 GET이 실패해도 저장 상태를 잃지 않는다.
409에서는 초안을 유지하고 자동 재시도하지 않는다. **Reload catalog** 후 변경 내용을
검토해야 한다. 디코더 저장은 다른 미저장 도메인/알림 폼의 revision을 갱신하거나
도메인 초안을 다시 로드하지 않는다.

한 ConfigService가 후보 구성과 TXT/A 함수를 검증·컴파일한 뒤 전체 설정 파일을
원자적으로 교체한다. 검증·컴파일·쓰기 실패는 이전 revision, 파일, 함수와 상태를 유지한다.
파일 교체가 커밋 지점이며 파일과 RAM의 분산 트랜잭션은 아니다. 프로세스 재시작은
커밋된 파일에서 복구한다. 파일 fsync는 수행하지만 디렉터리 fsync에 의한 전원 장애
내구성까지 보장하지 않는다. 설정 파일 경로가 없는 임시/임베디드 서버는 메모리만 갱신한다.
알려지지 않은 공개 설정 키도 보존하고 `_` 런타임 필드는 저장하지 않는다.
외부에서 직접 수정한 파일은 재시작 전까지 다시 병합하지 않는다.

성공 후 선택적 VT/알림 적용이나 이력 정리 실패는 200과 커밋된 revision을 유지하고
`warnings`에 정제된 코드를 반환한다. 예: `alerts_runtime_apply_failed`,
`vt_api_key_apply_failed`, `vt_cache_ttl_apply_failed`, `history_cleanup_pending`.
경고는 롤백이 아니므로 이전 revision으로 다시 저장하지 않는다. 선택적 연동은 writer
순서를 유지하지만 config/state lock 밖에서 실행된다. 이력 정리가 미완료인 대상의 재사용은
정리 완료까지 차단된다. 쓰기 실패의 HTTP 500은 기존 보안 경계의 일반 오류
`Service unavailable` + `request_id`를 사용하며 내부 경로나 자격증명을 노출하지 않는다.
운영 서버의 재시작이나 외부 연동 시험은 별도 승인이 필요하다.

## 기존 구현의 한계

- 기존 inline domain-precheck의 `vt_lookup_budget`는 디코더 후보 분석만 제한한다. 초기 선택 IP의 VT
  조회까지 제한하는 전역 quota가 아니다. SNS precheck는 기존 `DEFAULT_SOLAR_PROXY_HOSTS`
  경로를 사용하므로 config의 `DEFAULT_SNS_PROXY_HOSTS` 변경 반영을 가정하지 않는다.
- 관계 분석의 기존 `pairs[].score`와 `relationship_strength`는 의미가 다르다.
  순위/임계치와 assessment/confidence/quality를 확인하며 점수만으로 동일 봇넷을 단정하지 않는다.
- 외부 클라이언트→TraceDNS의 TLS 보장과 TraceDNS→정보 제공자 연결은 별개다.
  기존 MISP search 구현은 upstream 인증서 검증을 비활성화한다. 운영 MISP 연결의
  신뢰/네트워크 통제는 별도로 검토해야 하며 이 변경이 그 연결을 강화했다고 해석하지 않는다.

## 검증 범위

`make test`에 v1 로그인·설정 readback·revision 충돌·RBAC·CSRF·Host·Origin·감사 장애·
body 제한·경로 allowlist·실제 no-VT worker·job 소유권·클라이언트 subprocess 테스트를 포함한다.
오프라인 명세와 서버 명세 생성물의 동일성도 검사한다. `make lint`를 함께 실행한다.
이 테스트는 별도 임시 계정 DB/loopback 서버를 쓰며 운영 서비스/설정을 건드리지 않는다.
외부 HTTPS 배포의 프록시/인증서/방화벽 연결은 별도 운영 검증이 필요하다.
