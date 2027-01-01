# TraceDNS 변경 이력

## 1.0.0 — 리팩토링 전 기준선

기능 기준은 `ec17c9d65b81a7257f9b069270b7063e5fdf50a7`까지 병합한 코드다.
[VERSION](VERSION)은 애플리케이션 버전이며 `python dns_monitor.py --version`으로
확인한다. REST 경로 `/api/v1`, OpenAPI 버전과 저장 형식은 독립적으로 관리한다.

- Python 3.11·3.12의 기본 및 ENS 설치 조합, 의존성 감사와 회귀 검사를 CI에 연결했다.
- 최초 설정은 빈 대상으로 시작하며 관리자 초기화가 필요하다. ENS CLI는 명시적인 대상을 요구한다.
- 이력 검색 페이지 처리와 화면별 데이터 크기 제한을 추가했다. 변경 없는 이력과 빈 전송 큐의 불필요한 쓰기를 줄였다.
- 대상 식별, Query 결과, 관계 지도와 그래프를 분리했다. 재분석 응답은 현재 선택한 화면에 반영한다.
- 이 기준선에 [단일 서비스 Docker Compose](docs/security/deployment.md#compose) 배포 방식을 추가했다. 기존 Python CLI와 systemd 실행도 지원한다.

기존 설치는 설정·계정·이력·전송 원장을 유지한다. 초기화 명령을 다시 실행하지 않는다.
서버·HTML·정적 파일과 `VERSION`을 함께 교체하고 [전환 및 복귀 절차](docs/VALIDATION.md#production-cutover-record)를 따른다.
