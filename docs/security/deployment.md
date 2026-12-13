# 다중 사용자 운영

TraceDNS는 서버 세션과 로컬 SQLite 계정 DB를 사용한다. 무인 익명 운영으로 fallback하지 않는다.

## 최초 관리자

운영 서버의 서비스 계정으로만 아래 명령을 실행한다. 비밀번호는 인수·로그·설정 파일에 넣지 않으며 터미널에서 두 번 입력한다.

```bash
# 서비스 전용 DB에 최초 관리자 생성
.venv/bin/python -m security.cli --db /var/lib/tracedns/security/auth.sqlite bootstrap admin
```

DB 및 상위 디렉터리는 서비스 계정만 읽고 쓸 수 있어야 한다(0700/0600). 계정을 만들기 전 모니터 시작은 실패한다. 운영 DB·세션 파일을 저장소에 넣지 않는다.

## 실행과 TLS

외부 접근은 TLS 종료 reverse proxy 뒤에서 공개 origin과 신뢰할 프록시 IP를 명시한다.

```bash
# HTTPS reverse proxy 뒤 실행 예시
.venv/bin/python dns_monitor.py --security-db /var/lib/tracedns/security/auth.sqlite --http-host 127.0.0.1 --public-origin https://tracedns.example --trusted-proxy 127.0.0.1
```

`--insecure-http`은 기본적으로 loopback 바인딩에서만 허용된다. 신뢰된 내부망에서만 필요한 경우 `--allow-insecure-remote-http`와 `--public-origin http://<host>:<port>`를 함께 주어 원격 HTTP를 명시적으로 허용할 수 있다. 이 모드는 비밀번호·세션 쿠키·DNS 결과가 TLS 없이 전송되므로 인터넷, Wi-Fi, VPN 공유망에서는 사용하지 않는다.

## Docker와 systemd

두 예시 모두 한 인스턴스만 상태 디렉터리를 사용한다. HTTPS를 종료하는 프록시에서
공개 `Host`를 유지하고, 외부의 `X-Forwarded-For`를 버린 뒤 실제 클라이언트 IP
하나로 교체한다. 신뢰된 프록시가 아니면 전달 헤더를 무시한다. 프록시를 지정하지
않으면 뒤의 모든 사용자가 같은 IP 제한을 공유할 수 있다. 프록시에서도 로그인 요청
빈도와 연결 수를 제한한다. 백엔드 포트를 외부에 직접 공개하지 않는다.

저장소 루트에서 Docker 이미지를 만들고 **새 빈 볼륨에서 한 번만** 관리자를 생성한다.
기본 이미지는 ENS를 포함하며 개발·테스트 패키지를 설치하지 않는다. 서비스 프로세스는
UID/GID 10001이다. 바인드 마운트로 바꾸면 해당 소유자와 0700 권한을 먼저 준비한다.

```bash
docker build -t tracedns:local .
docker volume create tracedns-data
docker run --rm -it -v tracedns-data:/var/lib/tracedns tracedns:local \
  python -m security.cli --db /var/lib/tracedns/security/auth.sqlite bootstrap admin
docker run -d --name tracedns --restart unless-stopped --cap-drop ALL --read-only --tmpfs /tmp \
  -p 127.0.0.1:8000:8000 -v tracedns-data:/var/lib/tracedns \
  -e TRACEDNS_PUBLIC_ORIGIN=https://tracedns.example tracedns:local
docker inspect --format '{{.State.Health.Status}}' tracedns
```

`tracedns.example`을 실제 공개 호스트로 바꾼다. 실제 TCP 피어 주소와 그 피어의
독점 사용을 확인한 경우에만 `-e TRACEDNS_TRUSTED_PROXY=<IP>`를 추가한다.
컨테이너에서 보이는 피어가 호스트의 loopback 주소와 같다고 가정하지 않는다.
첫 실행은 설정이 없을 때만 빈 예제를 복사한다. 컨테이너를 교체해도 같은 볼륨을
다시 연결한다. 시크릿이나 운영 설정을 이미지에 복사하지 않는다.

systemd는 별도 대안이다. 로그인 불가능한 `tracedns` 시스템 사용자와 동명 그룹,
`/opt/tracedns`에 서비스가 수정할 수 없는 코드와 `.venv`를 준비한다. 저장소 루트에서
다음은 **신규 설치**에만 실행한다. 기존 설정을 덮어쓰지 않는다.

```bash
cd /opt/tracedns
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-bootstrap.txt
.venv/bin/python -m pip install -r requirements-ens.txt
.venv/bin/python -m pip check
sudo install -d -m 0700 -o tracedns -g tracedns /var/lib/tracedns
sudo install -m 0600 -o tracedns -g tracedns dns_config.json_example /var/lib/tracedns/dns_config.json
sudo -u tracedns .venv/bin/python -m security.cli --db /var/lib/tracedns/security/auth.sqlite bootstrap admin
sudo install -m 0644 deploy/tracedns.service /etc/systemd/system/tracedns.service
```

설치한 unit의 `TRACEDNS_PUBLIC_ORIGIN`과 신뢰할 로컬 프록시 주소를 확인·수정한 뒤
`sudo systemctl daemon-reload`와 `sudo systemctl enable --now tracedns`를 실행한다.
`curl -fsS -H 'Host: tracedns.example' http://127.0.0.1:8000/healthz`는 `{"status":"ok"}`만
반환한다. 생존 확인이지 저장소나 제공자 준비 상태가 아니다. 전송·관측 장애는
operator/admin으로 `/delivery-health?progress=1`에서 확인한다.

## 로그인, 유휴 만료와 감사량

- 검증 전에 시도를 저장한다. 15분 창에서 실패·진행 중 시도는 사용자와 IP 조합당
  5회, IP당 10회까지다. 다른 IP의 같은 이름은 최대 0.5초 지연만 적용한다.
  검증을 마치고 세션을 만들 때 최초 시도로부터 15분 이상 지났다면 다른 로그인
  요청이 없었더라도 세션을 발급하지 않는다(401). 새 요청에는 새 시도 기록이 필요하다.
  동시에 처리할 로그인 2개가 이미 사용 중이면 429가 발생할 수 있다.
  DB 전체의 유효한 시도 기록이 10,000건에 도달하면 기존 기록을 밀어내지 않고
  자리가 날 때까지 신규 로그인에 429를 반환한다. 기존 세션 조회는 계속 가능하다.
- 일반 GET과 자동 갱신은 유휴 시간을 연장하지 않는다. 세션 CSRF를 확인한 쓰기 및
  사용자 입력에 따른 명시적 활동 신호만 갱신한다. 기록 간격은 60초와 유휴 제한의
  절반 중 짧은 값이다. 기본 유휴 30분, 절대 만료 12시간이다.
- 실패 로그인, 제한 로그인, 익명 접근 거부는 각각 최근 60초 동안 출발지당 3건,
  전체 8건까지만 감사한다. 이 표본 한도는 저장소 인스턴스가 재시작하면 초기화된다.
  전체 시도 횟수나 DB 용량의 절대 상한이 아니다. 인증 성공과 인증된 작업은 생략하지 않는다.

## 외부 REST API / AI 클라이언트

`/api/v1`은 기존 UI와 동일한 세션·CSRF·역할·감사 경계를 통과한다.
프록시에서 공개 Host를 유지하고 `/api/v1` 경로를 그대로 전달한다.
별도의 익명 접근, CORS 허용, Bearer/API 키 우회를 추가하지 않는다.
외부 AI에는 viewer 또는 operator 전용 계정을 우선 사용하고, admin은 필요한 작업에만 부여한다.
계정의 최초 비밀번호 변경을 마친 뒤 secret manager로 클라이언트 환경에 주입한다.
`scripts/tracedns_api.py`는 HTTPS를 검증하고 세션을 메모리에만 보관하며 작업 후 로그아웃한다.
클라이언트는 서버의 LAN plaintext 허용 옵션과 무관하게 원격 HTTP를 거절한다.
API 계약/제한은 `docs/API.md`, AI 작업 절차는 루트 `SKILL.md`를 참고한다.

## 선택적 AI 제공자

외부 AI 클라이언트와 별개로, 기본 비활성화된 보조 기능은 네이티브 Ollama 또는
OpenAI-compatible Chat Completions를 명시적으로 선택한다. 관리자는 Settings의
AI provider(`#settings-ai`) 또는 admin 전용 `/ai/settings`에서 글로벌 revision을
확인해 URL·모델·발신 Bearer 키를 저장한다. 정상 설정 적용은 서버 재시작을 요구하지
않으며 저장 자체는 연결 검사·추론이 아니다. Bearer는 웹 로그인 우회가 아니다.

Ollama는 기존 정확한 모델 이름·digest와 루프백 HTTP origin을 유지한다. 숫자 루프백
또는 DNS 없이 `127.0.0.1`로 매핑되는 리터럴 `localhost`와 명시적 포트가 필요하다.
호환 제공자는 검증된 공개 HTTPS·전역 라우팅 주소 또는 명시적 loopback 정책을 쓴다.
사설 LAN·환경 프록시·리다이렉트·자체 서명 TLS는 허용하지 않는다. Job 요청은 임의
프롬프트·endpoint override를 받지 않으며 모델을 자동 다운로드하지 않는다.
로컬 런타임의 클라우드 차단·egress 정책과 모델 불변성은 런타임 소유자가 보장해야 하며,
루프백 주소만으로 증명되지 않는다. 외부 제공자에는 선택된 근거가 전송될 수 있으므로
보존 정책을 별도로 검토한다. `store=false`는 무보존의 증명이 아니다.

키는 기존 서버 설정 파일에 저장되고 공개 응답에는 존재 여부만 제공한다. 파일은
소유자 전용 권한으로 원자 교체되지만 암호화 저장이나 완전한 전원 장애 내구성을
보장하지 않는다. 설정 파일과 백업을 보호하고 키를 저장소·로그·브라우저 storage에
넣지 않는다. URL/제공자/정책 변경 시 기존 키를 암묵적으로 재사용할 수 없다.
자세한 역할·개인정보·자원 계약은 [LOCAL_AI.md](../LOCAL_AI.md)를 참고한다.

AI 작업은 admin도 원래 사용자·세션 경계를 우회할 수 없다. status/poll은 세션을
갱신하지 않는다. 추론 종료가 미확인인 `llm.provider` 기록은 감사 정리·재시작 후에도
차단을 유지한다. 단순 재시도나 오래된 DB 복원으로 이를 해제하지 않는다. 오프라인
복구는 TraceDNS와 이전 추론의 실제 정지를 운영자가 확인한 뒤 정확한 job ID로
수행하는 별도 확인 기록이며, 프로그램이 종료를 자동 증명하는 기능이 아니다.
호스팅 제공자의 실행 종료를 확인할 수 없다면 소켓 종료·키 변경·엔드포인트 교체를
정지 증거로 삼거나 `--confirm-provider-stopped`를 임의로 확인하지 않는다.

## 계정과 감사

저장된 대상 IP 재전송은 admin만 가능하며 legacy/versioned POST 모두 같은 Host/Origin,
세션·CSRF·사전 감사 경계를 사용한다. 본문은 최초 읽기부터 최대 4096바이트이고 임의
IP·destination·credential을 받지 않는다. `queued` 감사 결과는 접수이지 전달 완료가 아니다.
preview/confirmation은 검증된 `resend_id`로 연결하며 별도 보안 job을 만들지 않는다.
감사 완료 기록 장애나 네트워크 timeout 후에는 실제 접수가 됐을 수 있으므로 자동 재시도하지
않는다. 상세 운영 의미는 [DELIVERY_RESEND.md](../DELIVERY_RESEND.md)를 참고한다.

admin은 계정 생성·역할 변경·비활성화·임시 비밀번호 재설정·세션 철회와 전체 감사 로그/JSONL 내보내기를 수행한다. operator는 도메인과 분석/강제 조회를 관리한다. viewer는 저장된 관제 데이터만 본다. 마지막 활성 admin은 서버에서 보호한다.

감사는 UTC로 로그인, 계정/설정 변경, 권한 거절, 분석 및 강제 조회의 접수·완료/실패를 기록한다. 비밀번호, 세션·CSRF 토큰, API 키, webhook, 인증 URL은 기록/응답하지 않는다. 기본 보존은 180일이며 `--audit-retention-days`로 1–3650일을 지정한다.

감사 DB에 기록할 수 없으면 신규 사용자 작업은 503으로 차단된다. 기존 DNS 관측 루프는 유지되며 로그인한 UI에 감사 저장 장애가 표시된다. 재시작 시 완료되지 않은 intent는 `unknown`으로 보존한다.

<a id="history"></a>
## 관측 이력 보존과 복구

`<config-path>.history`는 서비스 전용 디렉터리로 유지한다. 대상별 JSON은 최근 변경
1,000건을 보관한다. `meta.events_discarded`는 누락된 과거 변경 수의 하한이다.
기존 파일이 이미 잘려 있었다면 그 이전 누락 수는 복원할 수 없다. 시작 시 잘리거나
지원하지 않는 형식의 파일은 같은 디렉터리에 `.corrupt-<ID>`를 붙여 원본 그대로
격리한다. 로그의 `quarantine_id`로 찾는다. 새 관측에 JSON으로 저장할 수 없는
`NaN`이나 무한대가 있으면 기존 정상 파일을 교체하지 않는다.

파일명은 대상명을 UTF-8로 퍼센트 인코딩한 것이다. 같은 대상에 현행 파일명과
다른 표기가 함께 있으면 현행 파일명을 우선하고 다른 표기는 원본 그대로 격리한다.
현행 파일이 손상됐더라도 다른 표기를 자동으로 복원하지 않는다. 유효한 구형 파일이
하나뿐이면 내용을 바꾸지 않고 현행 이름으로 옮긴다. 이때 기존 파일을 덮어쓰지
않으려면 같은 디렉터리에서 하드 링크를 만들 수 있어야 한다. 현행 이름 없이 구형
표기가 여러 개이거나 읽기·격리·이름 변경에 실패하면 시작하지 않는다. 서비스를
중지한 뒤 별도 복사본에서만 조사하고 새 관측 파일을 덮어쓰지 않는다.

`ip_history.sqlite`는 관리 IP와 AAAA 응답의 IPv6 주소를 보관한다. AAAA 주소를
집계해도 알림 대상에는 추가하지 않는다. 승인된 새 제공자 응답 하나에서 같은 주소는
한 번만 세고 여러 서버의 응답과 다음 주기의 같은 응답은 각각 센다. 원본 문자열 전부나 과거 JSON을
소급 집계하지 않는다. 이전 정상값 재사용과 전송 재시도도 새 관측이 아니다.
대상을 삭제하면 활성 JSON은 제거되지만 격리 원본과 장기 집계는 남는다. 같은 대상
식별자를 재등록하면 기존 집계에 이어진다. 첫 IP 관측 이후 읽기 전용 조회 예시:

```bash
sqlite3 -readonly /var/lib/tracedns/dns_config.json.history/ip_history.sqlite \
  'SELECT target, ip, datetime(first_seen,"unixepoch"), datetime(last_seen,"unixepoch"), observations FROM ip_history ORDER BY last_seen DESC LIMIT 100;'
```

시각은 UTC다. 집계와 JSON·전송 원장은 별도 트랜잭션이다. 잠금 경합으로 집계 쓰기가
시작되지 않았거나 롤백이 확인되면 같은 디렉터리의 `ip_history_pending.sqlite`에
대상·IP별 최초/최종 시각과 횟수만 임시 보관한다. 시작 시, 다음 집계 성공 시, 주기적인
유지보수 시 각각 최대 256개 키를 병합한다. 병합 전까지 위 조회에는 대기분이 빠진다.
두 DB의 기본 DELETE 저널 모드를 유지한다. 두 파일의 변경을 한 트랜잭션으로 처리할 수
없으면 병합하지 않는다. 대기 DB를 임의로 삭제하거나 한쪽만 복원하지 않는다.

집계 저장 지연이나 실패 시에도 관측은 계속한다. `history_persistence` 진단은 이후
저장이 성공해도 현재 프로세스에서 유지된다. `IP history write deferred`는 대기 저장,
`IP history write failed`는 누락 가능성을 뜻한다. 대기 DB의 데이터 파일 한도(기본
16 MiB), 디스크 부족, 저장 도중 비정상 종료 등으로 집계는 불완전할 수 있다. 커밋 결과가
불확실한 직접 쓰기는 중복 방지를 위해 재생하지 않는다. 집계와 격리본은 자동 만료하지 않는다.
관측 횟수는 양의 정수다. 64비트 정수 범위를 넘는 합계나 정수가 아닌 대기분은
반올림해 저장하지 않는다. 해당 묶음은 롤백하며 병합하지 못한 대기분은 남겨 둔다.

## 백업과 복구

설정, 보안 디렉터리와 `.history` 디렉터리 전체(격리본, IP 집계, 전송 원장과 복구 자료 포함)를 함께 보호한다.

서비스를 중지한 뒤 대기 DB를 포함한 모든 private DB와 관련 저널, `-wal`, `-shm`을 일관된 백업에 포함한다. 복원본의 소유자·권한을 검증하고, 필요하면 서버 로컬에서 `reset-password USER`를 실행한다. 감사 이벤트를 임의 수정하지 않는다.
