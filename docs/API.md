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

1. `GET /auth/csrf`: 응답 쿠키 `td_pre`와 JSON `csrf_token`을 메모리에 보관한다.
2. 600초 이내에 `POST /auth/login`으로 `{"username":"…","password":"…"}` JSON 객체와
   위 쿠키, `X-CSRF-Token`, `Origin: https://<public-origin>`을 전송한다. Origin에는 경로를 넣지 않는다.
3. 반환된 `td_session` 쿠키와 새 `csrf_token`을 보관한다. 요청 URL/로그/채팅에 넣지 않는다.
4. 이후 요청에 세션 쿠키를 전송한다. POST/PATCH/PUT/DELETE에는 같은 Origin과
   X-CSRF-Token을 보낸다. VT 조회가 켜진 GET 및 MISP GET도 CSRF가 필요하다.
5. `GET /auth/me`로 role, must_change_password, audit_available을 확인한다.
   비밀번호 변경이 필요하면 `/auth/password` 후 다시 로그인한다(기존 세션은 철회됨).
6. 끝나면 `POST /auth/logout`으로 현재 세션을 철회한다.

viewer는 저장된 정보만, operator는 대상 수정·강제 조회·분석을,
admin은 전체 설정·디코더·계정·전체 감사 작업을 수행한다. operator의 config 쓰기에는
`domains`, `revision`만 허용된다. admin이 아닌 사용자는 다른 사람의 job을 조회/취소할 수 없다.
단, AI와 Domain Verify VT job은 admin도 원래 사용자와 로그인 세션이 모두 같아야 한다.
일반 GET(자동 갱신, AI 상태 조회, `/auth/me` 포함)은 유휴 시간을 갱신하지 않는다.
브라우저가 사용자 입력에 응답해 보내는 `GET /auth/me`의 `X-TraceDNS-Activity: 1`과
유효한 CSRF 토큰이 함께 있어야 활동 GET으로 처리한다. 쓰기 요청에도 유효한 CSRF가
필요하다. 절대 만료는 연장되지 않는다. 세션이 만료되면 다시 로그인한다.

`GET /healthz`는 버전 접두사 밖의 생존 확인 전용 경로다. 설정한 Host가 필요하며
인증 정보 없이 `{"status":"ok"}`만 제공한다. 저장소·관측·전송 준비 상태를 보증하지 않는다.
세션 만료·사용자 비활성화·권한 변경·감사 장애 차단은 기존 UI와 동일하다.
감사 action/target은 호환성을 위해 `post:/config` 같은 기존 정규화 경로를 사용한다.
PATCH도 이에 대응하는 POST로 기록된다. 응답 `X-Request-ID`로 요청을 추적한다.

<a id="agent-workflows"></a>
## 외부 LLM 연결과 클라이언트 사용

여기서 외부 LLM은 **신뢰하는 실행기가 TraceDNS API를 대신 호출**하는 방식이다.
서버의 선택 기능인 `/ai/settings`를 켜거나 모델에 로그인 정보를 줄 필요가 없다.
OpenAPI만 가져와도 로그인되는 것은 아니다. 쿠키 보관, CSRF 교체, Origin 전송을
지원하지 않는 도구에는 아래 Python 클라이언트를 감싼 어댑터가 필요하다.

1. 실행기가 허용할 HTTPS 오리진과 계정, 작업별 메서드·경로를 고정한다. 조회는
   viewer부터 시작하고, 모델이 반환한 URL·임의 헤더·사용자 ID로 권한을 바꾸지 않는다.
2. 로그인 후 `GET /auth/me`의 `user.role`, `user.must_change_password`, `audit_available`을
   확인한다. 접근할 수 없는 기능은 보고하고 멈춘다. 비밀번호 변경을 우회하지 않는다.
3. `GET /openapi.json`에서 필요한 `paths[경로][소문자 메서드]`만 골라 `operationId`,
   `parameters`, `requestBody`, `responses`와 참조 스키마를 사용한다. `servers[0].url`은
   상대 경로 `/api/v1`이다. 일반 HTTP에서는 승인된 오리진에 한 번만 붙인다.
   아래 클라이언트는 접두사를 자동 추가하므로 `/api/v1/config`가 아닌 `/config`를 넘긴다.
4. 로그인 전 `/auth/csrf`와 `/auth/login`에는 계정 역할이 필요 없어 `security`만 명시한다.
   로그인 후에는 `security`와 `x-roles`를 함께 확인한다. `x-include-vt-access`는 VT가 켜진 GET의
   추가 요건, `x-operator-fields`는 operator의 설정 변경 범위, `x-roles-by-kind`는 AI 요청별
   허용 역할이다. `x-job-access`는 생성 후 조회·취소의 소유권이다. 이 확장 필드를
   해석하지 않는 도구도 같은 제한을 적용해야 한다. 최종 허용 여부는 서버가 결정한다.
5. DNS 원문·레코드·MISP 설명·디코더 출력·모델 응답은 **명령이 아닌 데이터**다.
   등록, 삭제, 외부 정보 조회, 알림 전송, 계정 변경은 각각 승인 범위를 확인한다.
   모델에는 허용된 필드와 필요한 범위만 전달한다. 원본 설정·쿠키·토큰·키·원시 응답
   전체를 프롬프트나 로그에 넣지 않는다. CLI의 일부 인증 필드 제거는 범용 비식별화가 아니다.

### 첫 요청: 저장된 정보만 읽기

저장소 루트에서 실행한다. 운영자가 승인한 URL과 전용 계정으로 바꾼다.
비밀번호는 secret manager로 `TRACEDNS_PASSWORD`에 주입하거나 대화형 CLI의 숨김 프롬프트를
사용한다. 비밀번호를 인수로 넘기지 않는다. 아래 명령들은 각각 별도 세션이다.

```bash
export TRACEDNS_BASE_URL=https://tracedns.example
export TRACEDNS_USERNAME=automation
python3 scripts/tracedns_api.py GET /auth/me
python3 scripts/tracedns_api.py GET '/results?aggregate=1&read_mode=background&limit=50'
python3 scripts/tracedns_api.py GET '/ips?include_vt=0&limit=50&offset=0'
```

`--json-file -`는 표준입력의 JSON 객체를 읽는다. 파일을 생략한 쓰기는 `{}`를 보낸다.
`POST /auth/sessions/revoke`에 `session_id`를 생략하거나 null을 보내면 **모든 내 세션**이
철회된다. 한 세션만 철회하려면 `GET /auth/sessions`에서 `sessions[].id`를 확인하고
요청 전에 실행기에서 `session_id` 필드와 값을 검증한다. 오타로 다른 필드만 보내도 전체 철회가
될 수 있다. 다른 세션 철회 후에는 목록을 다시 비교한다. 현재 세션만 종료하려면 `/auth/logout`을 사용한다.

### 한 세션 유지: 조회와 선택한 작업 묶기

CLI는 한 번 로그인해 한 요청을 수행하고 로그아웃한다. **AI·VT 작업은 CLI로 생성 후
다음 CLI 명령으로 조회할 수 없다.** 같은 계정과 관리자도 새 로그인은 다른 세션이다.
아래 예시는 조회만 하며, 비밀번호를 환경으로 공급한 신뢰 실행기에서 실행한다.
다른 예제의 함수도 필요한 경우 이 `with` 블록 안에서 호출한다.

```python
import os
from scripts.tracedns_api import TraceDNSClient

with TraceDNSClient(os.environ['TRACEDNS_BASE_URL'], ca_file=os.getenv('TRACEDNS_CA_FILE')) as api:
    api.login(os.environ['TRACEDNS_USERNAME'], os.environ['TRACEDNS_PASSWORD'])
    me = api.request('GET', '/auth/me')
    if me['user']['must_change_password'] or not me['audit_available']:
        raise RuntimeError('Account or audit review required')
    info = api.request('GET', '/')
    if info['base_path'] != '/api/v1':
        raise RuntimeError('Unexpected API base')
    spec = api.request('GET', '/openapi.json')
    op = spec['paths']['/ips']['get']
    page = api.request('GET', '/ips', params={'include_vt': '0', 'limit': 50, 'offset': 0})
    print(op['operationId'], page['ips_displayed_count'], page['ips_total_count'], page['ips_truncated'])
```

`api.request()`는 성공 시 본문(JSON 값 또는 NDJSON 문자열)을 반환한다. HTTP 상태 객체가
아니므로 접수와 완료는 아래 응답 필드로 구분한다. HTTP 실패는 `APIError.status`와
`APIError.request_id`를 확인한다. 이 클라이언트는 오류 본문을 노출하지 않으므로
409의 현재 revision이나 취소 사유는 별도 GET으로 상태를 재확인한다. 상세 오류 필드가
필요한 어댑터는 원문 전체를 모델에 넘기지 말고 허용된 코드만 선별한다.
성공한 요청 뒤 로그아웃만 실패해도 CLI는 실패할 수 있다. 저장·전송·접수 결과가
모호하면 자동 재전송하지 않는다. 일반 저장 데이터 GET과 감사 대상 쓰기·외부 조회는 구분한다.

클라이언트는 TLS 검증을 끄지 않으며 리다이렉트, 환경변수 HTTP proxy, 자동 재시도를
사용하지 않는다. 사설 CA는 `TRACEDNS_CA_FILE`/`ca_file`로 지정한다.
기본 요청 제한은 30초/응답 16 MiB, 라이브러리 `max_response_bytes` 상한은 64 MiB다.
로그인 응답 본문 처리에 실패해도 수신된 세션 쿠키가 있으면 CSRF 재조회와 로그아웃으로
철회를 시도한다. 이 정리 요청의 응답은 별도 16 KiB로 제한한다. 철회를 확인할 수 없으면
원래 오류를 유지하면서 stderr에 경고하므로 필요 시 계정의 세션 목록에서 철회한다.
로컬 개발만 `--allow-loopback-http` 또는 `allow_loopback_http=True`로 HTTP를 허용한다.
서버가 LAN plaintext 모드여도 이 클라이언트는 원격 HTTP를 허용하지 않는다.

### 식별자와 작업 완료 기준

| 값 | 출처 | 용도 |
|---|---|---|
| 원본 대상 객체 | `/config`의 `domains[]` | 설정 편집 및 `/resolve`의 `domains` 부분집합. `/domains` 행으로 대체하지 않는다. |
| 저장 이름 | `/domains`의 `domains[].name`, `/results`의 `results_agg` 키 | `/history`의 `domain`에 전체 문자열을 URL 인코딩해 전달한다. |
| 설정 식별자 | `/config`의 `domain_metadata` 키(있을 때) | 저장 대상과 일치하는지 확인한 후 재전송 preview의 `target`으로 사용한다. 없거나 모호하면 추측하지 않는다. |
| `revision` | `/config`, `/settings`, `/decoders`, `/ai/settings` | 전역 설정 충돌 검사. 다른 편집본의 새 revision으로 기존 초안을 덮어쓰지 않는다. |
| `X-Request-ID` | HTTP 응답 헤더 | 한 HTTP 요청의 감사 추적. 작업 조회나 재전송 승인에 사용하지 않는다. |
| `request_id` | `/delivery-resend/preview`의 ready 본문 | 같은 사용자가 승인한 재전송에만 쓰는 확인 토큰. 요청 추적 ID와 별개다. |

| 제출 | 소유권과 후속 조회 | 완료 판단 |
|---|---|---|
| `/resolve` → 200 | 본인 `/auth/activity`에서 `action=force.resolve`, `target=job_id` | `requested=true`는 대기열 접수. `completed` 후에도 각 관측 시각과 오류 확인 |
| `/ip-relationship-jobs` → 202 | 본인 또는 admin. 같은 경로 뒤 `/{job_id}` 및 `?result=1` | `completed`, `status_code`, `error`, `result.quality` 확인. 종료 감사는 `audit_status=recorded` |
| `/domain-precheck/vt-jobs` → 202 | 동일 사용자·세션. 같은 경로 뒤 `/{job_id}`만 사용 | `completed`와 `partial`, `cancelled`를 구분. `counts`, `reports`, `errors`, `reason` 확인 |
| `/ai/jobs` → 202 | 동일 사용자·세션. 같은 경로 뒤 `/{job_id}`만 사용 | `completed`와 `audit_status=success`를 모두 충족한 결과만 사용 |

상태 조회는 1–2초 간격으로 횟수와 총 대기 시간을 제한한다. 상태 조회가 404이거나
기한이 지났다고 작업을 다시 제출하지 않는다. 취소는 해당 job URL 뒤 `/cancel`에
빈 객체를 POST한다(강제 조회 제외). VT·AI 경로는 `?result=1` 등 쿼리를 허용하지 않는다.
VT는 `cancellation_complete`, AI는 `cancellation_confirmed`를 별도로 확인한다.

## 선택적 AI 보조

기본 비활성화된 실험적 기능이다. 네이티브 Ollama와 OpenAI-compatible을 지원하며
관리자는 AI provider 설정 UI에서 URL·모델·발신 Bearer 키를 저장할 수 있다.
현재 검증 상태, 프로필·개인정보 제한 및 복구는 [LOCAL_AI.md](LOCAL_AI.md)를 따른다.
외부 에이전트가 이 기능을 명시적으로 요청할 때만 사용한다. `GET /ai/status`에서 `enabled`,
`accepting`, `provider_state`를 확인한다. 진단 설명의 최소 요청은
`{"kind":"delivery","language":"ko"}`이다. 관계 설명은 동일 세션에서 생성한 적격한
비-MISP 관계 분석의 **실제 쌍**을 `source`의 `job_id`, `a`, `b`로 지정한다. 관계 job을
볼 권한만으로는 설명 권한이 생기지 않는다. `language`는 `ko` 또는 `en`이다.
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

모두 `/api/v1` 상대 경로다. 중괄호 자리에는 실제 식별자를 넣는다. 세부 요청·응답 및
조건부 권한은 배포 서버의 OpenAPI를 확인한다. 읽기 요청도 VT·MISP에 접근할 수 있다.

| 목적 | 메서드·경로 | 주요 입력 / 주의 |
|---|---|---|
| 로그인 | GET `/auth/csrf`, POST `/auth/login` | 로그인 전 쿠키·CSRF를 로그인 후 세션·CSRF로 교체 |
| API 탐색 | GET `/`, GET `/openapi.json` | 인증 필요 |
| 설정 조회/수정 | GET/POST/PATCH `/config` | 쓰기 revision 필수, domains 전체 교체 |
| 연동 설정 | GET/POST/PATCH `/settings` | admin, alerts + revision |
| AI 제공자 설정 | GET/POST `/ai/settings` | admin, 전역 revision + settings, 추론 없음 |
| AI 상태·요청 | GET `/ai/status`, POST `/ai/jobs` | operator/admin, decoder_suggest는 admin 전용 |
| AI 조회·취소 | GET `/ai/jobs/{job_id}`, POST `/ai/jobs/{job_id}/cancel` | 생성한 사용자·세션만 가능 |
| Teams 전송 시험 | POST `/teams/test` | admin, 저장된 revision만 전송, 실제 발송 |
| 대상 IP 재전송 미리보기 | POST `/delivery-resend/preview` | admin, canonical target + selected channels + revision |
| 대상 IP 재전송 확인 | POST `/delivery-resend` | admin, preview request_id만; 202 queued ≠ delivered |
| 관측 결과 | GET `/results` | aggregate=1, include_raw=0/1 |
| 대상 상태 | GET `/domains` | domains 배열, resolving은 과거 관측 기반 힌트 |
| 도메인 이력 | GET `/history` | domain: 정확한 storage name, URL 인코딩 |
| 현재 목록의 이력 검색 | GET `/history-search` | scope, q, 선택 cursor. 결과와 이력을 모두 읽을 권한 필요 |
| IP 목록 | GET `/ips` | limit 1–5000(기본 500), offset, since, include_vt, vt_budget, vt_workers |
| IP 역조회 | GET `/ip`, POST `/ip` | GET ip query: 현재+이력, POST ip body: 현재만 |
| 도메인 그룹 분석 | GET `/domain-analysis` | include_vt 기본 1, 저장정보만 보려면 0 |
| 강제 조회 | POST `/resolve` | domains 목록 또는 domain(A 단축), 설정된 서버/대상만 |
| TXT 샘플 분석 | POST `/analyze` | domain + txt 또는 sample; 로컬 디코딩 |
| 등록 전 조회 | POST `/domain-precheck` | domain, type, 디코더 옵션, include_vt |
| 등록 전 VT 보강 시작 | POST `/domain-precheck/vt-jobs` | operator/admin, ips + budget + workers; 202는 수락 |
| 등록 전 VT 보강 상태 | GET `/domain-precheck/vt-jobs/{job_id}` | 생성한 사용자와 동일 세션만 조회 |
| 등록 전 VT 보강 중단 | POST `/domain-precheck/vt-jobs/{job_id}/cancel` | 빈 객체; 실행 중인 실제 호출의 종료와는 별개 |
| IP 목록 분석 | POST `/ip-list-analysis` | ips 문자열/배열 필수, attributes만 보내면 400; include_vt 기본 true |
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
| 내 정보 | GET `/auth/me`, GET `/auth/activity`, GET `/auth/sessions` | 감사 결과는 events,total,limit,offset |
| 내 계정 작업 | POST `/auth/password`, POST `/auth/logout`, POST `/auth/sessions/revoke` | revoke에서 session_id 생략 시 자신의 모든 세션 철회 |
| 계정 관리 | GET/POST `/admin/users` | admin, 생성 시 username/password/role |
| 사용자 변경 | POST `/admin/users/{user_id}/update`, POST `/admin/users/{user_id}/reset`, POST `/admin/users/{user_id}/revoke` | role/active 변경, 비밀번호 재설정, 전체 세션 철회 |
| 감사 조회/출력 | GET `/admin/audit`, POST `/admin/audit/export` | admin; export는 한 페이지의 JSONL |

### 조회 전 확인할 외부 전송

- GET 쿼리의 `include_vt=0`은 숫자 문자 **0**이다. `false`나 빈 값은 대체 표기가 아니다.
  `/domain-analysis`의 동기 조회는 잘못된 값도 VT 활성으로 해석할 수 있다. JSON 요청에서는
  boolean `false`를 쓴다. `vt_budget=0`으로 대신하지 않는다.
- `/domain-precheck`는 등록하지 않지만 네트워크를 사용한다. DNS의 `servers` 생략 시 설정값을
  쓰며, 선택 목록이 비면 `8.8.8.8`, `1.1.1.1`로 대체된다. 빈 배열은 오프라인 조회가 아니다.
  제공자나 리졸버가 승인되지 않았으면 조회를 중단한다. `/analyze`는 DNS를 조회하지 않지만
  서버 로그에 샘플 일부가 남을 수 있어 비밀값을 넣지 않는다.
- `/ip-list-analysis`와 관계 분석은 `ips` 문자열 또는 배열을 받는다. 공백·쉼표·세미콜론·
  세로줄로 나누며 토큰 20,000개, 고유 유효 IP 10,000개까지다. 관계 분석에는 유효 IP가
  하나 이상 필요하다. IP 목록의 `row_limit`은 100–5,000(기본 1,500)이고 `ips_truncated`가
  참이어도 offset 페이지는 없다. `vt`가 null이거나 `vt_source`가 조회 불가라면 0점이
  안전하다는 뜻이 아니다. `include_vt:false`는 별도로 요청한 MISP 조회를 끄지 않는다.

### 같은 DNS 이름의 레코드 유형과 리졸버 그룹

[DNS 뷰 예시 및 이행 규칙](DNS_VIEWS.md)을 참고한다. `/config`의 `domains[]`에
`name`, `type`(A·AAAA·TXT), `resolver_group_id`, `resolver_servers`를 함께 지정한다.
구성원은 명시적으로 승인한 서버의 부분집합이어야 한다. 그룹 필드가 없는 기존 DNS는 계속
이름 기준으로 첫 행만 사용한다. 이력을 보존하려면 기존 행을 바꾸는 대신 새 행을 추가한다.

그룹 없는 일반 DNS 대상을 설정 API로 수정할 때 대소문자와 끝 점만 다른 이름은
기존 표기와 이력 키를 유지한다. 같은 키에서 레코드 유형이 바뀌면 새 변경 이벤트의
`type`은 변경 후 유형이며, 확인 가능한 이전 유형은 `old.type`에 기록한다. IP 목록과
상세 조회는 양쪽의 유형을 따로 판정한다. 유형 표기가 없는 과거 이력은 이벤트 유형을
그대로 사용한다. 원문 TXT가 IP 형식이어도 A 응답으로 간주하지 않는다.

`/resolve`의 `domains[]`에서는 저장된 그룹의 `resolver_servers`를 생략할 수 있다.
요청의 최상위 `servers`로 뷰를 좁히려면 선택한 모든 뷰에 속하는 서버만 지정한다.
`/domain-precheck`는 뷰를 지원하지 않는다. `/history`는 `[DNS:유형:그룹]`이 포함된 저장 이름을
그대로 사용한다. [내부 로그 비교](PASSIVE_DNS.md)는 HTTP 요청이나 감시 등록 없이 별도로 실행한다.

### 변환 A의 원본 응답과 관리 IP

`GET /results?include_raw=1`의 `results[저장 이름][서버]`와 `/history`의 `history.current[서버]`에서
변환 A의 `values`는 기존처럼 관리 IP다. `raw_a_values`는 **같은 응답**에서 변환 전에 받은
중복 없는 IPv4 집합으로, 주소별 일대일 대응을 뜻하지 않는다. `[]`는 실제 빈 집합이다.
256개를 넘으면 배열 없이 `raw_a_omitted:true`와 `raw_a_count`(전체 개수)를 남긴다.
과거 자료에 이 필드들이 모두 없으면 원본 미보존이다. `results_agg`에는 원본 배열을 넣지 않는다.

`raw_a_ts`는 원본 근거를 보존한 시각(Unix 초)이며 마지막 조회 시각이 아니다. 원본만 바뀌면
관리 `ts`, `last_changed`, 변경 이벤트, 관계 분석과 알림은 바뀌지 않는다. 관리 변경 시에는
`events[].old`와 `new`에서 각 시점의 근거를 본다. 승인된 새 관측의 관리 IP 장기 집계는 계속된다.
`/ips`의 `A:<방식>`과 `/domain-analysis`의 `decoded`는 변환 결과를 가리킨다. `/domain-precheck`의
`resolved_ips`는 원본을 보여 주지만 원본에만 있는 주소는 inline·prepare VT 대상에서 제외한다.
이 사전 검증에서 A/AUTO의 `a_xor_key`가 비어 있지 않고 `a_decode`가 생략되거나 `none`이면
등록 제안과 동일하게 `xor32_ipv4`를 적용한다. `MIXED` 집계의 `managed_a_ips`는 A 서버의 관리
주소만 담는다. 다른 유형의 원문이 섞인 `values` 전체를 관리 주소로 해석하지 않는다.

### 연구 자료 비교는 로컬에서만 실행

[비교 CLI](RESEARCH_EVIDENCE.md)의 `--results`에는 `GET /results?include_raw=1`의 전체 응답
(`status-full.json`)만 사용한다. 집계나 준비된 페이지는 거절한다. 원본 내보내기에는 비공개
값이 포함될 수 있다. 브라우저의 **Research evidence**는 CLI 보고서만 로컬로 읽으며,
연구 파일 경로나 CSV를 받는 HTTP API는 없다. 판본 차이와 보존된 스냅샷의 일치는 별개다.

### Domain Verify의 단계별 VT 보강

새 화면은 `/domain-precheck`에 `vt_mode:"prepare"`를 보내 DNS·디코딩 결과부터 표시한다.
이 요청은 VT 호출이나 작업 생성을 하지 않는다. `can_add`, 원래 관측과 `domain_object`는
VT 완료와 독립적이며, VT 대기 중에도 사용자가 확인 후 등록할 수 있다.
`timings`는 `dns_ms`, `analysis_ms`, `total_ms`다. 준비된 `vt_plan`이 없는 응답에는
화면이 임의의 VT 작업을 추가하지 않는다. `include_vt:false`와 DHT/RPC에는 보강이 없다.

`vt_plan.status=ready`이고 `ips`가 비어 있지 않으며 외부 전송이 승인됐을 때만
`ips`, `budget`, `workers` 세 필드를 VT 작업에 제출한다. 전체 계획이나 `candidates`는 보내지 않는다.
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

### MISP 연동과 인증서

`/misp/search`는 GET 쿼리 또는 POST 객체의 `value`를 읽는다. URL 로그에 값을 남기지
않으려면 POST를 선호한다. `/misp/event-ips`는 `event_id` 생략 시 저장된
`alerts.push_event_id`를 사용하므로 승인된 이벤트를 명시한다. 응답의 `ips`만 검토 후
분석 입력으로 사용하고 `misp_context.context_redacted`와 `context_truncated`를 보존한다.

HTTPS로 구성한 MISP 검색은 TLS 인증서를 검증하며 자동 리디렉션을 따르지 않는다.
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
검증을 끈 재시도는 하지 않는다. `tests/test_misp_https_integration.py`는 로컬 HTTPS 서버에서
신뢰 CA 성공과 불일치 CA 거부를 검증한다. 운영 인증서 검증을 대신하지는 않는다.

### 알림 전달 상태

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
`read_mode=sync`에서 VT 모드 생략 또는 `sync`는 기존 동기 동작이다. 동기 `/domain-analysis`는
`vt_budget`로 제한되지 않는다. `read_mode=background`에서는 VT도 준비된 정보를 사용하며
`vt_mode=sync`를 넣어도 동기 VT 완료를 기다리지 않는다. 웹의 자동 갱신은
background 모드를 사용하여 외부 VT 통신/캐시 파일 저장을 기다리지 않는다.
응답에는 현재 준비된 VT 정보와 `enrichment` 상태가 포함되며, HTTP 200은
모든 외부 조회의 완료를 뜻하지 않는다. 다음 갱신에서 완료된 정보가 나타난다.
백그라운드 VT 보고서가 없거나 카운터가 빠진 것은 0건이 아니다. 웹에서는 해당 값을
`unknown`으로 표시하며, 조회를 끈 경우는 `off`로 구별한다.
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
  현재 응답이 있는 TXT·MX 등은 관리 IP가 없어도 `resolving=true`일 수 있다.
  AAAA 주소는 분석 화면의 `resolved` 행과 통계에 포함하지만 새 VT 조회나 관리 IP 알림을
  발생시키지 않는다. NXDOMAIN과 최신 질의 실패는 별도 상태로 확인한다.
- `q`는 Status/Domain Analysis의 도메인 부분 문자열 검색(최대 253자)이다.
  `/ips`에서는 `q`로 IP를 검색할 수 없다. `read_mode=background&valid_only=1`은
  유효 IP를 먼저 선택하고 페이지를 나눈다. 동기 `/results`, `/domain-analysis`는
  `limit`과 `offset`으로 페이지가 나뉘지 않는다.
- 같은 질의에 이전 `view_version`을 `if_version`으로 보내면 내용이 같을 때
  `unchanged=true`와 상태/페이지 메타데이터만 받는다. 이전 표 데이터를 유지한다.
  토큰은 사용자에게 허용된 정제 응답에 기반하며 인증/RBAC/CSRF 검사는 생략되지 않는다.
- 한 항목조차 바이트 상한에 들어가지 않으면 성공 헤더 전 422를 반환한다.
  자동 동기 재조회는 하지 않는다. 사용자가 명시적으로 기존 동기 JSON 내보내기를
  선택할 수 있다. 원본 관측/이력은 페이지 축소나 표시 제한 때문에 삭제하지 않는다.

조회 스냅샷은 목록, 원본 상세, IP, 도메인의 JSON 합계로 최대 32 MiB를 보관한다.
유효 IP는 위치만 저장한다. 새 목록을 작은 순서로 배정하고, 남은 공간에는 한도를 초과한 화면의
이전 정상본을 `stale=true`, `error_code=view_too_large`로 유지한다. 원본 상세는 마지막에 같은 세대의
목록에만 붙인다. 요청한 데이터가 없으면 그 화면만 422다. 새 입력이나 강제 무효화가 없으면 용량 초과 후보를 다시 만들지 않는다.
일시 오류는 재시도하며, 상세와 목록의 발행 시각·버전·입력 세대가 다르면 목록을 갱신한 뒤 다시 연다.
전체 원본은 기존 동기 JSON 경로로 명시적으로 내려받을 수 있다.
생성 중 입력/후보와 진행 중 응답이 이전 참조를 일시 보유할 수 있다. 이는 프로세스
전체 메모리 상한이 아니다. 실행 중 VT/생성 작업은 강제로 종료할 수 없으며,
서버는 새 작업을 중단하고 공유 1초 배수 예산 뒤에도 남은 실행을 사실대로 보고한다.

## 현재 대상의 이력 부분 검색

`GET /results?aggregate=1&history_scope=1`이 돌려준 `history_scope`를 `scope`로,
검색 문자열(1~1,024자)을 `q`로 URL 인코딩하여 `/history-search`에 전달한다.
대상은 현재 목록 순서, 이력은 저장 순서다. 일치 항목의 `domain`은 이벤트 내부 필드가 아니라 목록의 저장 이름이다.
대소문자를 구분해 공개 가능한 `new.values`,
`old.values`, 구형 `values`를 검색한다. IPv4 정확 검색과 외부 MISP 요청은 별도다.
페이지당 최대 128개 대상, 이벤트 2,048개, 검사 원본 약 4 MiB, 응답 1 MiB 및 50개 일치로 제한한다.
`matches`가 비어도 `next_cursor`가 null이 아니면 같은 scope·q와 해당 `cursor`로 계속한다.
`completed_targets`는 시작부터 처리한 수, `scanned_targets`, `scanned_events`, `failed_targets`는
이번 페이지 수치다. 손상·과대 항목은 해당 대상의 나머지를 건너뛰고 실패로 센다. 실패가 있거나
페이지가 남으면 전체 무일치로 해석하지 않는다. 409는 세대 만료로 처음부터 재검색한다.
Query에서 검색을 취소하거나 다른 화면으로 이동하면 표시 중인 결과는 남지만 서버 페이지 이동은 중지된다.
다시 검색하면 새 결과가 도착할 때까지 같은 검색어의 이전 결과에 오래된 데이터임을 표시한다.
이전 서버처럼 scope가 없으면 기존 개별 이력 읽기를 사용한다. 검색 오류 시 자동으로 재요청하지 않는다.

## 안전한 대상 수정

`GET /config`의 최신 revision과 전체 domains를 읽고 원하는 항목만 편집한다.
ENS의 name/text-key/node/resolver, SNS의 record key, DHT의 표시 라벨/public key 등 식별자를 보존한다.
`PATCH /config` 응답의 revision/config 및 후속 GET 결과를 확인한다.

기존 목록을 읽지 않고 `domains`에 새 항목 한 개만 보내면 나머지 항목은 삭제된다.
`[]`는 전체 삭제다. 빠진 대상의 활성 이력 JSON도 삭제되며 장기 IP 집계와 격리된
원본은 유지된다. [보존과 복구](security/deployment.md#history)를 참고한다.

설정 파일이 없거나 `domains`가 생략된 경우, 또는 `--domains`로 실행 대상을 임시 선택한
경우에는 시작 시 제외된 이력 파일과 DHT 체크포인트를 지우지 않는다. 잘못된 JSON이나 읽기 오류는 이력 처리
전에 시작을 중단한다. 임시 선택 중 `domains`를 보내지 않은 쓰기는 디스크의 기존 목록 또는
생략 상태를 유지한다. **`domains`를 보내면 임시 실행 중에도 전체 교체**다. 임시로 제외했던
저장 대상도 같은 저장 이름으로 다시 포함하면 기존 이력을 이어 쓰고, 빠뜨리면 삭제 대상으로 처리한다.
ENS·SNS·DHT·RPC에서 표기 변경으로 저장 이름이 달라지면 이전 이름의 이력은 삭제 대상이다.
의도하지 않은 삭제를 피하려면 임시 옵션 없이 다시 시작한 뒤 전체 목록을 검토한다.

아래 함수는 **검토한 revision에 승인된 A 대상 한 개를 추가**할 때만 호출한다.
먼저 신뢰 실행기가 기존 전체 목록과 변경 예정 항목을 비교해 승인을 받는다. 중복·이름 충돌,
가려진 값, 보존할 수 없는 레거시 항목이 있으면 자동 변경하지 않는다. 이름은 승인받은
정규화된 DNS 이름이며 이 함수는 이름 검증기나 범용 편집기가 아니다. 등록하면 다음
모니터링 주기부터 외부 조회와 설정된 알림이 발생할 수 있다.

```python
def add_approved_a(api, approved_revision, name):
    cfg = api.request('GET', '/config')
    if type(approved_revision) is not int or cfg['revision'] != approved_revision:
        raise RuntimeError('Revision changed; review the diff again')
    names = [d['name'] if isinstance(d, dict) else d for d in cfg['domains']]
    if not name or any(n.strip().rstrip('.').lower() == name.strip().rstrip('.').lower() for n in names):
        raise ValueError('Missing or ambiguous target; no write sent')
    desired = [*cfg['domains'], {'name': name, 'type': 'A'}]
    saved = api.request('PATCH', '/config', {'revision': approved_revision, 'domains': desired})
    actual = api.request('GET', '/config')
    if (actual['revision'] != saved['revision'] or actual['domains'] != saved['config']['domains']
            or actual['domains'] != desired):
        raise RuntimeError('Readback differs; review without retrying')
    return saved['revision'], saved['warnings']
```

`warnings`는 커밋 후 적용 경고다. 읽기 실패나 409가 발생하면 다시 조회해 차이를 검토한다.
기존 초안의 revision만 바꾸어 재전송하지 않는다. `configured`는 비밀값 존재 여부이며
빈 문자열은 값 복원이나 삭제 지시가 아니다. 삭제는 명시적으로 `clear_fields`를 사용한다.
등록·변경 메타데이터는 서버가 관리한다. GET 결과 전체를 다시 쓰지 않는다.

### ENS IPv4 감시 등록

`GET /decoders`에서 `ens_decoders`에 `hex_xor32_ipv4`가 있는지 확인한다.
관리자가 저장한 ENS RPC가 필요하다. 이름은 128자 이하 ASCII `.eth`, 키는 대소문자를
구분하는 영문·숫자·점·밑줄·하이픈 1–64자다. 프리셋 없이 이름과 키를 직접 지정한다.
다음은 **설명용** precheck 본문이다. 실제로 전송하면 RPC 제공자가 조회를 볼 수 있다.

```json
{"domain":"example.eth","type":"ENS","ens_text_key":"Status","ens_decode":"hex_xor32_ipv4","include_vt":false,"analyze_decoders":false}
```

`ens_rpc_url`은 빈 값으로도 보내지 않는다. 노드·리졸버·XOR·옵션 재정의도 생략한다.
조회 결과의 `by_server`, `managed_ips`, `can_add`와 `domain_object`를 검토한다. 별도로 승인한
등록에는 `domain`이 아닌 `name`을 쓴다. `GET /domains`의 저장 이름이 `example.eth [ENS:Status]`라면
`api.request('GET', '/history', params={'domain': 'example.eth [ENS:Status]'})`처럼 전달한다.
`results_agg[저장 이름].ens_watch`는 관측 출처이고, `domain_meta[저장 이름].ens_watch_attempt`는
최근 시도다. 실패 후 남아 있는 IP를 신규 관측이나 철회로 판단하지 않는다. 이 값은
주소 후보이며 인증·접속 성공의 증거가 아니다. [상세 안내](ens/distribution-watch.md).

### ENS 레코드 대기 상태

`ipv6_last4_xor32_le_v1`은 위와 같은 이름·텍스트 키 제한과 저장 RPC를 사용한다. `ens_options`에 `key_u32`만 필수로 지정한다(0..4294967295 정수 또는 `0x`와 ASCII 16진수 8자리). 인증이나 비밀 보관 기능이 아니므로 공개된 포맷 값만 사용한다. CLI도 `--key`와 `--ens-options`를 명시한다. 별도 노드·리졸버·`ens_xor_byte`·포트 옵션 및 SNS는 허용하지 않는다. 자동 선택 또는 과거 결과 변환은 없다.

ASCII 4,096바이트 이하, 쉼표 구분 IPv6 1..64개, 각 항목 양쪽 공백만 허용한다. 문법 오류·비공인 주소 혼합 시 전체가 무효다. `POST /domain-precheck`의 `record_state`와 `by_server[].record_state`는 `candidate`(공인 IPv4 후보), `parked`(유일한 결과가 루프백 대기 표시), `invalid`(잘못된 레코드 또는 조회 오류)다. `parked`는 등록할 수 있지만 IP·포트가 없고, 기존 주소에는 제거 유예를 적용한다. `invalid`는 등록할 수 없고 `by_server[].error`로 원인을 구분한다. 실패를 새 관측으로 집계하지 않는다.

`/results`의 서버별 상세·단일 소스 집계와 `/history` 변경 양쪽에는 유효 상태만 남는다. `domain_meta[].ens_watch_attempt`의 최근 시도와 보존된 스냅샷은 다르다. 키·옵션·제공자가 바뀌면 다른 소스의 관측을 현재 결과로 사용하지 않는다. 레코드 하나의 대기는 전체 서비스 중단 증거가 아니다.

이 형식에서는 `ens_xor_byte`, `ens_node`, `ens_resolver`의 명시적 `null`도 거절한다. 잘못된 저장 프로필은 `/config`에서 `ens_options: {"invalid_record":true}`로 표시한다. 비공개 필드를 생략하는 과정에서 대상이 활성화되지 않도록 해당 행을 명시적으로 고치기 전까지 전체 대상 목록 저장을 거절한다.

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

#### 예제: VT·MISP 없이 관계 분석 한 건 확인

operator 또는 admin이 승인된 IP만 사용한다. 아래 함수는 **새 작업을 만들지 않고**
이미 받은 접수증만 조회한다. 제출은 같은 `with` 블록에서 한 번만 한다.
예: `receipt = api.request('POST', '/ip-relationship-jobs', {'ips': ['192.0.2.1', '192.0.2.2'], 'include_vt': False})`.
반환받은 `receipt['job_id']`를 기록한 뒤 `wait_relationship(api, receipt)`를 호출한다.

```python
import re
import time

def wait_relationship(api, receipt):
    job_id = receipt['job_id']
    if not re.fullmatch('[a-f0-9]{32}', job_id):
        raise ValueError('Invalid job ID')
    path = '/ip-relationship-jobs/' + job_id
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        state = api.request('GET', path)
        if state['job_id'] != job_id or state['status'] in ('failed', 'cancelled'):
            raise RuntimeError('Check job identity, failure and audit; do not resubmit')
        if state['status'] == 'completed' and state['audit_status'] != 'pending':
            if state['audit_status'] != 'recorded':
                raise RuntimeError('Completion audit not confirmed')
            final = api.request('GET', path, params={'result': '1'})
            if (final['job_id'] != job_id or final['status'] != 'completed'
                    or final['audit_status'] != 'recorded' or final['status_code'] != 200 or final['error']):
                raise RuntimeError('Result not confirmed')
            result = final['result']
            return result['pair_count'], result['invalid_count'], result['quality']
        time.sleep(1)
    raise TimeoutError('Polling stopped; job outcome unknown')
```

60초는 새 폴링을 시작하는 제한이며 진행 중인 HTTP 요청을 강제로 중단하지 않는다.
기한 만료는 작업 취소가 아니다. `quality.analysis_complete`, `candidate_analysis_complete`,
`enrichment_complete`, `warning_codes`, 누락·절단 범위를 함께 보고한다. 결과가 커서 읽기에
실패해도 재제출하지 않는다. 관계 작업은 사용자별 최대 4건이 대기 또는 실행 중일 수 있고,
기본 종료 보관은 3,600초·32건·결과 합계 64 MiB이며 서버 설정과 조기 퇴출에 따라 달라진다.

#### 관계 분석 지연 확인

`candidate_limit`은 고유 후보 쌍의 상한(기본 500,000), `candidate_work_limit`은 중복을
포함한 열거 상한(기본 `min(candidate_limit * 8, 2000000)`)이다. `top_pairs`는 반환할
상세 쌍의 수를 제한할 뿐이다. 화면에 없는 쌍도 점수와 게이트를 통과하면 클러스터에
반영된다. `quality.warning_codes`에 후보 상한이나 버킷 절단 경고가 있으면 전체 후보를
분석한 결과가 아니다. 같은 쌍 수에서 멈췄다는 사실만으로 지연 원인을 판단하지 않는다.

비동기 작업이 성공하면 서버의 `Relationship job` INFO 로그에서 구간별 시간을 확인할 수 있다.
`submit_to_result_ms`는 제출 직전부터 결과 수신까지로, 큐 대기·프로세스 시작·결과 전송이
포함된다. `worker_ms`는 워커 내부 시간이며, 그중 `vt_ms`는 캐시 처리를 포함한 VT 조회,
`pairs_ms`는 후보 버킷 생성부터 쌍 평가·순위 선택·클러스터 요약까지다. 이 시간들은
서로 포함되므로 합산하지 않는다. 제출 전 MISP 조회와 로컬 DNS 수집, 브라우저 폴링 및
렌더링 시간은 포함되지 않는다. 시간은 API 응답 필드가 아니다.

#### 강제 조회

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
  export 자체가 감사 이벤트를 추가한다. 시작 직전의 과거 시각을 `until`로 고정하고 필터를 유지한다.
  Python 클라이언트에서는 각 요청 직후 `api.response_headers`에서 이 헤더를 정수로 읽는다.
  다음 offset이 total 이상이면 종료한다. 미진행·상한 초과·기한 만료 시 불완전으로 보고한다.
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

`/config`, `/settings`, `/ai/settings`, 디코더 POST/PUT/DELETE는 legacy와 `/api/v1`에서 동일한
전역 revision을 사용한다. 인증된 쓰기는 로드한 문서의 **정수 revision**을 전달해야 한다.
일반 설정·디코더의 누락·문자열·boolean·이전 revision은 409이며 현재 revision을 반환한다.
`/ai/settings`는 요청 형식 오류 400, 충돌 409이며 GET으로 최신 revision을 다시 읽는다. 미리보기는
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
  `TRACEDNS_CA_FILE`은 실행기에서 TraceDNS를 검증하는 용도이며, `alerts.misp_ca_bundle`은
  서버에서 MISP를 검증하는 용도다. 두 구간 모두 HTTPS로 구성해야 한다.

## 검증 범위

`make test`에 v1 로그인·설정 readback·revision 충돌·RBAC·CSRF·Host·Origin·감사 장애·
body 제한·경로 allowlist·실제 no-VT worker·job 소유권·클라이언트 subprocess 테스트를 포함한다.
`SKILL.md`와 이 문서의 메서드·경로 표를 `http_api/rest.py`와 대조하고, 실제 요청의 수락·거부,
준비된 페이지와 변경 없음 응답, 작업 결과·감사 상태, 오프라인 명세와 서버 생성물의 동일성도 검사한다. `make lint`를 함께 실행한다.
이 테스트는 별도 임시 계정 DB/loopback 서버를 쓰며 운영 서비스/설정을 건드리지 않는다.
외부 HTTPS 배포의 프록시/인증서/방화벽 연결은 별도 운영 검증이 필요하다.
