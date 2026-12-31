# TraceDNS 리팩토링 가이드

TraceDNS는 초기에 단일 `dns_monitor.py` 중심으로 구현되었고, 현재는 모니터링 엔진, HTTP API, 런타임 상태, 프론트엔드가 단계적으로 분리된 구조입니다. 이 문서는 현재 코드 구조를 기준으로 유지보수 위치와 테스트 방법을 정리합니다.

변경 위치별 소유권, 호환 어댑터, 테스트 작성 원칙 및 구조 회귀 방지 기준은
[`docs/MAINTAINABILITY.md`](docs/MAINTAINABILITY.md)를 함께 참고합니다.

## 현재 구조

### 실행 진입점

- `dns_monitor.py`: CLI 인자 처리, 설정 로드, HTTP 서버 시작, 모니터링 루프 실행을 담당합니다.
- `http_server.py`: `ThreadingHTTPServer` 구성과 웹 UI/API 핸들러 연결을 담당합니다.

### 모니터링 엔진

- `monitor/engine.py`: 도메인별 조회 사이클, 변경 감지, 알림 배치, 제거 IP reconciliation을 담당합니다.
- `monitor/collect.py`: DNS/ENS 조회 결과를 `Snapshot`으로 수집하고 TXT/A/ENS 디코더를 적용합니다.
- `monitor/runtime_state.py`: `current_results`와 `history`를 안전하게 snapshot으로 복제하고 상태 버전을 관리합니다.
- `monitor/lifecycle.py`, `monitor/state_utils.py`, `monitor/stores.py`: NXDOMAIN lifecycle, 활성 IP 집계, 설정 snapshot을 보조합니다.
- `monitor/config_service.py`, `monitor/repository.py`: 설정 commit과 승인된 관측의 상태/영속화 경계를 소유합니다.
- `monitor/lookup_runtime.py`, `monitor/delivery_runtime.py`: 조회 작업과 알림 전달의 수명을 소유합니다. 운영 경로와 레거시 helper의 실패/last-good 의미가 같다고 가정해 합치지 않습니다.

### HTTP API

- `http_api_handlers.py`: 기존 handler 메서드와 provider 주입 지점을 보존하는 조립/라우팅 계층입니다.
- `tracedns/ip_list.py`: IP-list 입력 검증, 조회 예산, 결과 집계와 분석 힌트를 소유합니다. HTTP adapter는 제공자 함수를 사용 시점에 연결합니다.
- `http_api/domain_precheck.py`: 대상 추가 전 입력 검증, provider 조회, decode 분석 및 응답 조립을 분리합니다. 서버나 AI 서비스를 새로 생성하지 않습니다.
- `http_api/domain_analysis.py`: `/domain-analysis`의 도메인별 IP 목록과 AS 요약을 조립합니다. 스냅샷과 조회 함수는 HTTP 어댑터가 주입합니다.
- `http_api/ip_projection.py`: 이미 확보한 current/history snapshot을 IP row로 바꾸는 순수 계산입니다. snapshot 획득·lock·cache publication은 기존 HTTP 어댑터가 소유합니다.
- `http_api/basic_handlers.py`: `/config`, `/results`, `/decoders` 같은 기본 조회 핸들러를 분리했습니다.
- `http_api/settings_handlers.py`: `/settings` 읽기/저장을 담당합니다.
- `http_api/relationship_handlers.py`: Botnet IP relationship 분석 API를 담당합니다.
- `http_api/relationship_topology.py`: 후보 생성·작업량 제한, 연결 성분, 표시용 순위와 이웃 상한을 담당합니다.
- `tracedns/relationship_presentation.py`: 기존 분석 결과에서 클러스터 설명과 표시용 그래프를 생성합니다. 점수를 다시 계산하거나 외부에 조회하지 않습니다.
- `http_api/relationship_scoring.py`: 순수 점수·gate·evidence assessment를 소유합니다. AI facts/evidence도 이 leaf에서 직접 가져오며 HTTP/job/VT 모듈을 우회합니다.
- `http_api/decoder_crud.py`: custom decoder 조회·preview·수정 API를 담당합니다.
- `http_api/context.py`, `http_api/utils.py`: 핸들러 공용 context와 JSON 응답 유틸리티입니다.

### 디코더와 외부 연동

- `txt_decoder.py`, `a_decoder.py`, `ens_decoder.py`: TXT/A/ENS 디코딩과 custom decoder DSL을 담당합니다.
- TXT create/preview와 register는 같은 builder를 사용합니다. A/ENS와는 숫자·bytes·인증 의미가 다르므로 이름이 비슷하다는 이유로 범용 실행기로 합치지 않습니다.
- `dns_query.py`, `ens_query.py`: DNS 및 ENS 조회를 담당합니다.
- `vt_lookup.py`: VirusTotal 조회와 디스크 캐시를 담당합니다.
- `alerts.py`, `mispupdate_code.py`: Teams/MISP 알림과 MISP attribute/sighting 처리를 담당합니다.

### 프론트엔드

- `dns_frontend.html`, `dns_frontend.css`, `dns_frontend.js`: 웹 UI입니다.
- `static/history_view.js`: 선택 대상, 요청 취소, 최근 이력의 누락 경고와 지연 렌더링을 소유합니다.
- `static/domain_verify_view.js`: 검증 요약과 근거 표의 페이지 이동을 담당합니다. 요청 취소와 결과 보관은 `dns_frontend.js`에 남습니다.
- `static/relationship_map.js`: 관계 분석의 국가별 수치, 로컬 지도 파일 읽기·재사용, SVG 표시와 이전 마커 해제를 담당합니다. 국가 선택 시 입력 변경·분석 실행·표로 포커스 이동은 `dns_frontend.js`가 처리합니다.
- `static/relationship_graph.js`: 서버 그래프 또는 구형 쌍 목록에서 표시 대상을 고르고 Cytoscape 레이아웃, 선택 상세와 인스턴스 해제를 담당합니다. 탭 전환·분석 요청·결과 보관과 키보드용 표는 `dns_frontend.js`에 남습니다.
- `delivery_health.js`, `ai_settings.js`: 독립적인 health/AI settings lifecycle을 소유하는 factory입니다. HTML에서 main 전에 정의를 읽고, main의 기존 초기화 위치에서 명시적으로 설치합니다.
- `dns_frontend.js`에는 공통 화면 상태와 아직 분리하지 않은 Settings/relationship 기능이 남아 있습니다. 전체 화면을 옮기기 전에 draft/revision·auth invalidation·request owner 경계를 먼저 고정합니다.
- Botnet Graph/Map 렌더링은 브라우저 안정성을 위해 표시 개수 cap과 렌더 캐시를 사용합니다. 서버 API 응답 스키마는 그대로 유지하고, UI에서만 표시량을 제한합니다.

## 유지보수 원칙

- API 스키마와 `dns_config.json` 키 이름은 사용자 설정과 테스트가 의존하므로 임의 변경하지 않습니다.
- 공유 상태를 읽을 때는 `monitor.runtime_state`의 snapshot 함수를 우선 사용합니다.
- 상태 변경 후에는 필요한 경우 `bump_state_version()`을 호출해 `/results`, `/ips` 캐시가 갱신되도록 합니다.
- 대량 데이터 UI는 테이블/그래프/지도 렌더링을 한 번에 무제한 수행하지 않고, cap, in-flight guard, AbortController, render signature 캐시를 사용합니다.
- VT/MISP 같은 외부 연동은 테스트에서 실제 네트워크 호출에 의존하지 않도록 mock 또는 캐시 경로를 사용합니다.
- 순수 계산과 UI factory는 실제 모듈을 직접 로드하여 테스트합니다. 큰 JS 파일에서 주석/인접 함수명으로 소스를 잘라 실행하는 테스트를 새로 만들지 않습니다.
- 구조 gate의 줄 수는 품질 점수가 아니라 재악화 방지 상한입니다. 한 줄 압축이나 큰 closure의 통째 이동으로 수치를 맞추지 않습니다.

## 테스트

```bash
make maintainability
make lint
make test
```

`make lint`는 Ruff 뒤에 구조 계약도 실행합니다. `make test`는 Makefile이 선택한
Python으로 다음 pytest 명령을 실행합니다. 전체 suite에는 Node/Chromium fixture도
있으므로 저장소 지정 Python/ENS 의존성과 브라우저 환경을 준비해야 합니다.

```bash
python3 -m pytest -q tests
```

브라우저 무응답 관련 변경을 검증할 때는 Botnet IP Analysis에서 300개 이상의 IP를 넣고, Relationships 설정을 `Top pairs=5000`, `Pair gate=off`, `Min score=0`으로 둔 뒤 Table/Graph/Map 전환을 반복해 확인합니다. VT API 호출이 필수는 아니며, VT off 또는 캐시된 응답으로도 UI 안정성을 확인할 수 있습니다.

### Botnet relationship 품질 및 coverage gate

`quality` 응답은 전체 완전성(`analysis_complete`)과 후보 분석/VT enrichment 완전성(`candidate_analysis_complete`, `enrichment_complete`), 후보/bucket/pair heap 제한, VT eligible/attempted/report coverage와 `warning_codes`를 제공합니다. 기본 VT 정책은 global-unicast IP만 외부 조회 대상으로 삼고, 각 `ip_features` 항목의 `scope`, `vt_eligible`, `vt_source`, `country_source`로 enrichment 출처를 설명합니다. 비동기 job은 아직 취소 가능한 executor future일 때만 `cancelled: true`를 반환하며, 이미 실행 중인 작업은 HTTP 409와 `reason: already_running`을 반환합니다. 완료 결과 보존은 `TRACEDNS_IP_REL_JOB_MAX_TERMINAL` 개수와 `TRACEDNS_IP_REL_JOB_MAX_RESULT_BYTES` 총 byte 상한으로 제한됩니다.

`make botnet-coverage`는 전체 `tests`를 한 번 실행하고 관계 분석(handler·scoring·topology·presentation)과 이력·인증을 두 그룹으로 나눠 분기를 포함한 커버리지를 측정합니다. 어느 한 그룹이라도 80% 미만이면 실패합니다. 측정용 임시 파일은 성공과 실패 모두 자동 정리됩니다.

```bash
make botnet-coverage
```

Task 6 측정 기록: 테스트 보강 전 `http_api/relationship_handlers.py`는 branch coverage 75%로 `--fail-under=80` gate가 실패했고, 보강 후 93%로 통과했습니다.

## 향후 정리 후보

- `http_api_handlers.py`에 남은 relationship job admission/POST 라우팅을 별도의 계약으로 분리할 수 있습니다. custom decoder CRUD 분리는 이미 완료된 작업입니다.
- relationship 분석의 큰 orchestration 함수와 ConfigService의 잔여 HTTP 역의존을 후속 대상으로 검토합니다. 이번 분리로 모두 해결되었다고 보지 않습니다.
- `dns_frontend.js`의 Settings는 저장·초안·권한 변경 회귀 테스트를 먼저 마련한 뒤 분리합니다. 그래프와 지도는 분리된 모듈의 표시·해제 테스트를 유지합니다. CSS cascade 변경은 별도 검증합니다.
- 패키지 실행/테스트 편의를 위해 `pyproject.toml` 또는 명시적 package layout을 도입할 수 있습니다.
