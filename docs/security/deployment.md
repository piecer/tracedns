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

<a id="compose"></a>
### Docker Compose로 신규 설치

호스트에서 HTTPS 리버스 프록시를 사용하는 경우의 권장 경로다. Docker Engine 28 이상과
`up --wait --wait-timeout`을 지원하는 Compose v2를 사용한다. 프록시는 별도이며 이 구성은 TLS 인증서를 발급하지 않는다.
호스트의 `127.0.0.1:8000`으로 전달하고 공개 `Host`를 유지한다. 컨테이너의 포트에 다른
비신뢰 서비스가 접근하지 않도록 한다. 프록시 없이 로컬에서 쓸 때는 [Python 빠른 시작](../../README.ko.md#quick-start)이 더 간단하다.

[compose.yaml](../../compose.yaml)은 기존 Dockerfile과 `deploy/start.sh`로 모니터 하나만 실행한다.
ENS와 MISP를 포함하고 UID/GID 10001로 동작한다. 루트는 읽기 전용이고 `/tmp`는 임시 공간이다.
영구 상태는 `/var/lib/tracedns`에 연결한 **외부 이름 볼륨 하나**에 둔다. 볼륨 이름이나 공개 주소를 생략하면
구성을 거부한다. 기존 볼륨을 찾지 못해도 새 볼륨으로 자동 대체하지 않는다.

저장소 루트에서 예시 호스트를 실제 HTTPS 호스트로 바꾼다. 아래 두 값을 이후 명령에도 같은 값으로 유지한다.
`TRACEDNS_TRUSTED_PROXY`는 기본적으로 비운다. 컨테이너가 보는 실제 TCP 피어가 프록시 전용 IP인 경우에만
지정한다. 호스트의 loopback이나 공유 브리지 주소를 임의로 신뢰하지 않는다.

```bash
export TRACEDNS_PUBLIC_ORIGIN=https://tracedns.example
export TRACEDNS_VOLUME=tracedns-data
export TRACEDNS_TRUSTED_PROXY=''
docker compose config --quiet
docker compose build
docker volume ls --format '{{.Name}}'
```

**이미 같은 이름의 볼륨이 있다면 여기서 멈춘다.** 다음은 신규 설치에서 한 번만 실행한다.
관리자 비밀번호는 터미널에서 두 번 입력한다. 명령 인수·이미지·환경 변수에 넣지 않는다.

```bash
docker volume create "$TRACEDNS_VOLUME"
docker compose run --rm tracedns python -m security.cli \
  --db /var/lib/tracedns/security/auth.sqlite bootstrap admin
```

초기화 성공 후 기동한다. 설정과 이력 디렉터리가 모두 없을 때만 빈 예제가 복사된다.
이력만 있으면 시작을 거부한다. 이력을 지우거나 예제를 붙여 넣지 말고 원래 설정을 복구한다.
재기동에는 초기화 명령이 필요 없다.

```bash
docker compose up -d --wait --wait-timeout 90
docker compose ps
docker compose exec -T tracedns python dns_monitor.py --version
```

공개 HTTPS 주소에서 로그인하고 설정과 전송 상태를 확인한다. `healthy`는 생존 확인일 뿐이다.
기동 실패 시 `docker compose ps -a`로 확인하고 `docker compose stop`으로 재시작을 멈춘다.
`docker compose down`으로 컨테이너를 내린 뒤에도 외부 볼륨은 유지한다. 업데이트는 백업 후
`docker compose up -d --build --wait --wait-timeout 90`으로 한다. 볼륨을 삭제하거나 초기화하지 않는다.

<a id="compose-migration"></a>
### 기존 설치를 옮길 때

**기존 프로세스를 멈추거나 복원본을 처음 실행하기 전**에 기존 서비스의 실제 실행 인수와 저장 설정을 대조한다.
기본 Compose는 기존 Python의 명령행 옵션을 이어받지 않는다. 아래 조건이 다르거나 확인되지 않으면
전환을 중단하고 기존 Python 또는 systemd 실행을 유지한다.

- `--domains`·`--servers`로 임시 선택한 설치, 설정 없이 CLI만 쓴 설치는 그대로 옮기지 않는다.
  저장된 대상·유형·제공자와 실제 감시 범위가 일치하고 `--interval`·`--max-workers` 등도 같은지 확인한다.
  설정 파일이 있어도 빈 대상 목록 또는 누락된 대상은 기동 중 관련 이력 삭제를 허용할 수 있다.
- `--audit-retention-days` 180일, `--session-idle-minutes` 30분, `--session-hours` 12시간이 기본이다.
  기동 직후 감사 정리가 실행되므로 기존 보존 기간이 더 길면 기록이 조기 삭제될 수 있다.
  기본값이 아닌 보존·세션 정책, 여러 신뢰 프록시 등 별도 운영 옵션이 필요한 설치에는 이 구성을 쓰지 않는다.

1. [전환 체크리스트](../VALIDATION.md#production-cutover-record)에 따라 전송과 쓰기를 멈추고
   기존 자동 재시작도 중지한다. 일관된 전체 백업을 먼저 검증한다. **같은 상태에 두 인스턴스를 실행하지 않는다.**
2. 기존 Docker 설치라면 실제 볼륨 이름을 확인해 `TRACEDNS_VOLUME`에 지정한다. Python 설치라면
   별도 복원용 볼륨에 아래 구조를 준비한다. 기존 설정을 빈 예제로 대체하거나 관리자를 새로 만들지 않는다.

   | 원본 | 볼륨 루트 기준 대상 |
   | --- | --- |
   | `--config` 파일과 해당 `.history/` 전체 | `dns_config.json`, `dns_config.json.history/` |
   | `--security-db`를 포함한 전용 디렉터리 | `security/` (`auth.sqlite` 및 대응 저널 포함) |
   | 사용 중인 VT 캐시와 MISP 대기 배치 | `vt_cache.json`, `misp_sighting_batch.json` |

3. 복원본에서 소유자 10001:10001, 전용 디렉터리 0700, 민감 파일 0600과 설정 경로를 확인한다.
   파일 목록과 체크섬을 먼저 대조한 뒤 각 DB의 무결성을 검사한다. 검사 자체가 WAL·SHM을 생성할 수 있다.
   호스트의 `127.0.0.1` DNS·RPC·Ollama는 컨테이너의 loopback에서 보이지 않는다. 호스트 전용 연동이나
   별도 파일 경로가 필요한 경우 Python/systemd를 유지한다. 호스트 네트워크나 평문 원격 옵션으로 우회하지 않는다.
4. 복원 검증이 끝나면 기동 단계만 실행한다. 계정, 대상, 이력, 전송 상태를 비교한다. 복귀 시 후보를 먼저 멈추고
   전환 이후의 관측과 전송 내역을 대조한다. 원본과 복원본을 동시에 운영하지 않는다.

### systemd로 신규 설치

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
