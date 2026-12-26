# DNS 리졸버 뷰: 기존 감시 이름에 RR·관측 범위 추가

기존 DNS 대상과 이력을 유지하려면 **기존 행을 수정하지 말고 새 행을 추가**한다. 새 행은 이미 승인된 이름과 `servers`에 등록된 리졸버만 사용한다. 별도 수집기, 이름 탐색, 자동 리졸버 선택은 없다.

## 이행 규칙

- 그룹 필드가 모두 없는 문자열·객체는 기존 형식이다. DNS 이름의 대소문자와 마지막 점을 무시해 중복을 판정하고, 여러 RR이 들어와도 **첫 행**을 사용한다. 저장 이름의 대소문자와 기존 이력 파일은 바꾸지 않는다. ENS/SNS/DHT/RPC 키도 그대로다.
- 뷰는 `domains` 배열의 한 객체에 `name`, `type` (`A`, `TXT`, `AAAA`), `resolver_group_id`, `resolver_servers`를 함께 적는다. 별도의 최상위 그룹 표는 없다. 이름은 점으로 구분된 1–63자의 ASCII 영숫자·`_`·`-` 레이블이며 끝 점 하나는 허용한다. URL 이스케이프한 저장 이름과 `.json`이 한 파일명(255바이트)에 들어가야 한다.
- 그룹 ID는 `[a-z0-9][a-z0-9_-]{0,31}`이다. `resolver_servers`는 중복 없는 IPv4/IPv6 리터럴 문자열 배열(1–64개, 영역 ID 제외)이다. 각 값은 관리자가 설정한 `servers` 배열(1–64개)의 항목과 정확히 일치해야 한다. 같은 ID를 쓰는 모든 행은 이름·RR이 달라도 같은 집합을 지정한다. 순서는 집합 판정에 영향을 주지 않으며 조회 대상은 `servers` 순서로 고른다.
- `App.Example.`의 TXT, 그룹 `west`라면 설정 메타데이터 키는 `app.example|DNS|TXT|west`, 결과·이력·제거 유예의 출처는 `app.example [DNS:TXT:west]`이다. DNS에 보내는 이름에는 이 접미사를 붙이지 않는다. 동일한 세 요소를 중복 등록해도 대상이 늘지 않는다. 레거시 저장 이름과 충돌하는 뷰는 거절한다.
- 이름·RR·그룹 ID 변경은 이전 대상을 삭제하고 새 대상을 만드는 작업이다. 이전 키의 활성 이력 파일은 삭제 대상이며 자동 이전되지 않는다. 같은 키에서 서버 집합만 바꾸면 기존 변경 이벤트는 남기되, 이전 집합의 현재 스냅샷과 NXDOMAIN 판정은 초기화한다. 중간 조회 없이 원래 집합으로 되돌려도 새 응답이 필요하다. 서버 순서만 바꾸는 것은 집합 변경이 아니다. `dns_view_revisions`는 이 구분을 재시작 후에도 유지하는 내부 설정이다. HTTP로 보내거나 직접 수정하지 않는다.
- 이미 시작했거나 대기 중이던 이전 정의의 결과는 새 정의에 반영하지 않는다. 제거 유예는 기존처럼 관리 IP 단위이며 다른 뷰에도 남아 있는 IP는 전체 소실이 아니다. AAAA는 관측 이력이며 관리 IP 알림으로 승격되지 않는다.
- 기존 DNS의 기본 리졸버는 새 뷰의 승인 목록이 아니다. 명시적으로 저장한 `servers` 또는 시작 시 지정한 `--servers`만 사용한다. 이미 저장된 뷰는 파일 자체에도 유효한 `servers` 목록이 필요하다. 다른 설정을 저장할 때 기본값을 승인 목록으로 복사하지 않는다.

## Settings에서 사용

1. **Settings → Domain settings**에서 기존 행을 확인한다. 관리자는 **Advanced server configuration**의 `Servers`를 직접 입력하고 저장해 승인한다. 표시된 기본값을 그대로 승인하려면 해당 목록을 다시 입력한다. 입력하지 않은 서버 목록은 저장 요청에 포함하지 않는다.
2. **+ Add Domain**으로 같은 이름의 새 행을 만들고 RR을 고른다. **Resolver group ID**와 **Group servers**(쉼표로 구분한 등록 IP)를 함께 입력한다. 둘 다 비어 있는 새 행은 레거시 방식이다.
3. **Save** 후 행 제목의 `[DNS:RR:그룹]`을 확인한다. **View / edit configuration**에서 같은 그룹의 모든 행을 일관되게 수정한다. 기존 뷰를 일반 행으로 되돌릴 때는 필드만 비우지 말고 삭제와 신규 등록을 구분한다. **Remove**는 확인한 행을 제외한 현재 폼 전체를 저장한다.
4. **Force Resolve**는 현재 폼의 대상들을 저장된 정의로 요청한다. 변경 사항은 먼저 저장한다. 성공 표시는 큐 접수이지 조회 완료가 아니다.

## HTTP 예시

기존 로그인·CSRF 절차를 사용한다. `GET /api/v1/config`의 현재 `revision`과 **전체** `domains`를 읽고 필요한 새 행을 덧붙여 `PATCH /api/v1/config`로 보낸다(`POST /config`도 동일). 아래는 `revision`이 7이고 `servers`에 문서용 주소 `192.0.2.1`, `192.0.2.2`가 이미 있으며 기존 행이 `App.Example.` 하나인 경우다. 운영자 권한에서는 `revision`과 `domains`만 전송한다.

```json
{
  "revision": 7,
  "domains": [
    {"name": "App.Example.", "type": "A"},
    {"name": "App.Example.", "type": "A", "resolver_group_id": "west", "resolver_servers": ["192.0.2.1"]},
    {"name": "App.Example.", "type": "TXT", "resolver_group_id": "west", "resolver_servers": ["192.0.2.1"]},
    {"name": "App.Example.", "type": "AAAA", "resolver_group_id": "east", "resolver_servers": ["192.0.2.2"]}
  ]
}
```

`POST /api/v1/resolve` 또는 `POST /resolve`에서는 다음처럼 저장된 뷰만 선택할 수 있다.

```json
{"domains":[{"name":"app.example","type":"TXT","resolver_group_id":"west"}]}
```

- 선택자에서는 `resolver_servers`를 생략할 수 있고, 보내면 저장된 집합과 같아야 한다. 요청 최상위 `servers`는 생략하면 각 뷰의 전체 집합을 사용한다. 명시하면 **선택한 모든 뷰에 속하는** 비어 있지 않은 부분집합이어야 한다. 일반 `domain` 문자열은 레거시 대상만 가리킨다. `/domain-precheck`는 뷰 선택을 지원하지 않는다.
- `GET /api/v1/domains` 또는 `GET /api/v1/results`에서 저장 이름을 확인한다. 예: `GET /api/v1/history?domain=app.example%20%5BDNS%3ATXT%3Awest%5D`.
- 잘못된 그룹, 일치하지 않는 구성원, 사용 중인 서버만 제거하는 설정 변경은 HTTP 400으로 거절한다. 리비전 충돌(409)은 설정을 다시 읽어 조정한다. 저장 파일에 그룹 정보가 불완전하거나 명시된 `servers`가 없으면 이력 정리·조회 전에 시작을 중단한다. 기본 공용 DNS로 대체하지 않는다. 파일에서 승인 목록과 모든 관련 행을 함께 바로잡은 뒤 다시 시작한다.
