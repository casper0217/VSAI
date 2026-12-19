# Arena의 Linux 가상머신 복원 검사

같은 조건에서 비교하려면 앞 실험에서 바뀐 상태가 다음 실험에 남지 않아야 한다. [복원 검사](../vsai/arena/environments/vm_check.py)는 이 컴퓨터에서 실제 Linux를 부팅하고, 메모리와 디스크의 시험 값을 함께 되돌릴 수 있는지 확인한다. 제품 실행과 빠른 테스트에서는 VM을 자동으로 띄우지 않는다.

## 어느 때에 무엇을 쓸까

| 상황 | 방법 | 확인할 수 있는 범위 |
| --- | --- | --- |
| 일반 개발과 보고서 대조 | 기존 Python 가상환경과 오프라인 검사 | 패키지 분리, 같은 입력에서의 결과와 오류 처리 |
| 실험 전후 초기화 | 별도 Linux VM 한 대와 스냅샷 | 메모리와 임시 디스크 복원, 합성 보고서의 판정·근거 대조 |
| 기존 Stack A의 정상 업무 반복 | VM 한 대에서 FastAPI와 SQLite를 함께 실행 | 응답과 저장 상태 대조, 세션과 감사 기록의 초기화 |
| 여러 서비스의 동작 비교 | 향후 필요할 때 VM 내부의 서비스를 분리 | 서비스 간 상태와 기록이 함께 초기화되는지 추가 검증 필요 |

마지막 구성은 제안 단계다. 각 앱마다 VM을 따로 둘지는 운영체제를 분리해야 하는지, 복원 시간과 메모리 비용이 얼마인지 측정한 후 결정한다. VM 밖으로 보낸 요청이나 외부 저장소의 변경은 스냅샷으로 되돌릴 수 없다.

## 2026-12-19에 확인한 결과

`e91cf6e` Git 추출본에서 QEMU 10.2.1의 소프트웨어 실행 방식(TCG), 가상 CPU 1개, 메모리 512 MiB, 임시 디스크 16 MiB를 사용했다. 이 호스트에서는 KVM 장치를 사용할 수 없었다. 한 번의 준비·부팅·변경·복원·종료·디스크 대조까지 3.32초였다. 웹앱 실행 시간이나 반복 실행 평균은 측정하지 않았다.

| 검사 시점 | 메모리 | 디스크 | 게스트 확인 |
| --- | --- | --- | --- |
| 부팅 후 저장 | BASELINE | BASELINE | 부팅 ID 기록, 인터페이스는 lo 한 개 |
| 값 변경 후 | MODIFIED | MODIFIED | 동일한 부팅 ID와 lo 확인 |
| 스냅샷 복원 후 | BASELINE | BASELINE | 동일한 부팅 ID와 lo 확인 |
| VM 종료 후 | 해당 없음 | 첫 512바이트를 호스트에서 대조 | BASELINE과 이어지는 0바이트 504개 확인 |

QEMU의 [네트워크 카드 비활성화 옵션](https://www.qemu.org/docs/master/system/invocation.html)과 [스냅샷 저장·복원 명령](https://www.qemu.org/docs/master/system/monitor.html)을 사용한다. [QMP](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html)는 표준 입출력으로, 콘솔은 두 프로세스만 공유하는 로컬 소켓으로 연결한다. 외부 포트, 호스트 디스크, 공유 폴더, 계정 자료를 게스트에 제공하지 않는다. 고정된 시험 값만 변경하고 종료 후 임시 파일을 정리한다.

## 같은 검사를 실행할 때

Linux x86-64에서 샌드박스를 지원하는 `qemu-system-x86_64`, `qemu-img`, GNU `cpio`, 정적으로 링크된 `/usr/bin/busybox`가 필요하다. 초기 RAM 디스크에서 직렬 콘솔과 virtio 블록 장치를 사용할 수 있는 신뢰된 커널을 준비한다. 실행기는 다운로드나 설치를 하지 않는다. 커널 파일과 SHA-256은 각각 준비하고, 배포처의 검증된 패키지 정보와 대조한다.

```bash
env -i PATH=/usr/bin:/bin .venv/bin/python -B -m vsai.arena.environments.vm_check \
  --kernel "$KERNEL" --sha256 "$KERNEL_SHA256"
```

검증 당시의 Ubuntu 커널 패키지는 `linux-image-7.0.0-48-generic_7.0.0-48.48_amd64.deb`였다. 패키지와 추출한 부팅 파일의 해시는 다르다. 위 명령에는 **부팅 파일**의 해시를 넘긴다.

| 당시 입력 | SHA-256 |
| --- | --- |
| 패키지 | `2dbea377706d1344c0bd9e98d094356e9698311bdc4d7b0aa457b42417e7d109` |
| 커널 부팅 파일 | `f913bd9c704ac8a5fc7f06603d8edc5f93714e9ebadade2a846c4cb0beb410a3` |
| 생성한 초기 RAM 디스크 | `16099c6622e024b4078644d14167717020072e38eeec369e88bb344898cbb113` |

종료 코드 0과 위 네 행의 결과를 모두 확인한다. 커널 불일치, 부팅 ID 변경, 추가 인터페이스, 한쪽만 복원, 시간 초과, 종료 후 디스크 불일치는 성공으로 기록하지 않는다. [빠른 검사](../tests/arena/test_vm_check.py)는 오류 처리와 실행 설정을 검증한다. 실제 부팅은 위 명령으로 별도 확인한다.

## 2026-12-19 · 실제 대시보드 코드로 저장본 검토

합성 보고서 한 건에 요청 접수 기록 E1과 저장 완료 기록이 없다는 근거 E2를 넣었다. 저장된 판정은 판단 보류(`INCONCLUSIVE`)다. [게스트 실행 코드](../vsai/arena/environments/vm_review_guest.py)는 단계나 정답을 받지 않고 매번 [제품의 저장본 조회 함수](../vsai/dashboard/results.py)를 새 Python 프로세스에서 호출한다. [호스트 검사](../vsai/arena/environments/vm_review.py)는 두 파일의 해시, 조회 상태, 기존 판정과 근거의 번호·순서·내용, 한계와 후속 조치를 대조한다. [빠른 검사](../tests/arena/test_vm_review.py)에 정상 입력 두 파일의 해시를 고정했다.

```bash
env -i PATH=/usr/bin:/bin .venv/bin/python -B -m vsai.arena.environments.vm_check \
  --kernel "$KERNEL" --sha256 "$KERNEL_SHA256" --review
```

위 기본 조건에 Ubuntu의 `/usr/bin/python3` 기반 가상환경과 프로젝트의 Pydantic 의존성이 필요하다. 실제 검증은 CPython 3.14.4와 Pydantic 2.14.4에서 수행했다. 실행기는 지정된 제품 모듈과 Python 실행에 필요한 파일, 합성 입력만 임시 부팅 환경에 추가한다. 프로젝트 전체, 과거 실행, 검증용 정답과 외부 입력은 넣지 않는다. 이 검사는 Linux x86-64의 해당 라이브러리 배치를 전제로 한다.

| 순서 | 검토한 입력 | 조회 상태 | 반환한 판정과 근거 |
| --- | --- | --- | --- |
| 1 | 원본을 읽고 스냅샷 저장 | saved | 판단 보류, E1과 E2 |
| 2 | 가상 디스크의 JSON에서 E2만 E9로 변경, 문서 유지 | unverified | 없음 |
| 3 | 같은 스냅샷으로 첫 복원 | saved | 원본과 일치 |
| 4 | 메모리의 Markdown 끝에 한 줄 추가, JSON 유지 | unverified | 없음 |
| 5 | 같은 스냅샷으로 두 번째 복원 | saved | 원본과 일치 |

`saved`는 과거 저장본을 읽을 수 있다는 뜻이다. `unverified`에서는 판정·근거와 조치 안내를 반환하지 않는다. 손상 단계의 입력 해시도 각각 대조해 파일이 실제로 바뀌었는지 확인한다. 최초 개발 실행은 Python 하위 모듈이 누락돼 원본 단계에서 중단됐다. 포함 목록을 수정한 뒤 `d76f145` Git 추출본에서 다섯 단계가 모두 통과했다. 종료 후 호스트가 첫 512바이트와 뒤의 JSON 4,096바이트를 다시 읽어 대조했다.

해당 실행의 총시간은 26.86초였다. 기본 복원만 별도로 실행했을 때는 3.51초였다. 출력의 단계별 시간은 첫 단계에 부팅 대기가 포함되고 스냅샷 명령과 종료 후 대조는 총시간에만 포함된다. 첫 오류에서 종료 코드 1로 중단한다. 빠른 검사와 원격 CI는 실제 VM을 부팅하지 않는다.

이 결과가 입증하는 범위는 저장본의 일관성과 복원이다. 판정 자체의 정확성, 양쪽 파일을 함께 바꿨을 때의 출처 인증, 전체 디스크 무결성, 사람 검토 효과는 별도 검증 대상이다.

## 2026-12-19 · Stack A의 정상 업무 실행과 복원

[게스트 실행 코드](../vsai/arena/environments/vm_stack_guest.py)가 기존 [FastAPI 앱](../vsai/arena/environments/stack_a/backend.py)과 [SQLite 초기화 코드](../vsai/arena/environments/stack_a/database.py)를 사용한다. 합성 업무 한 건의 소유자로 로그인해 변경 전 조회, 상태 변경, 변경 후 조회를 수행한다. 통신은 게스트 안의 127.0.0.1에 한정한다. 외부에서 주소·계정·요청 본문을 입력받지 않는다.

```bash
env -i PATH=/usr/bin:/bin .venv/bin/python -B -m vsai.arena.environments.vm_check \
  --kernel "$KERNEL" --sha256 "$KERNEL_SHA256" --stack-a
```

기본 VM 설정과 Ubuntu 시스템 Python 기반 가상환경을 사용한다. 게스트 커널에는 ext4와 루프백 TCP 지원이 필요하다. 호스트에서는 `/usr/sbin/mkfs.ext4`로 새 임시 디스크 파일을 준비하며, 종료 후 `qemu-img`와 `/usr/sbin/debugfs`로 파일을 읽는다. 호스트에 가상 디스크를 마운트하지 않는다. 이 실행에서 사용한 버전은 QEMU 10.2.1, CPython 3.14.4, FastAPI 0.168.1, Uvicorn 0.57.0이다. [실행 환경](../vsai/arena/environments/vm_runtime.py)의 패키지 목록은 해당 환경 기준이며 FastAPI의 의존성인 `opentelemetry-api`도 필요하다.

| 시점 | 업무 상태 | HTTP와 일치한 감사 기록 | 세션 | 초기 DB와 바이트 단위 일치 |
| --- | --- | --- | --- | --- |
| 초기화 직후 | open | 0건 | 0건 | 기준 |
| 첫 실행 | in_progress | 4/4 | 1건 | 달라짐 |
| 첫 복원 | open | 0건 | 0건 | 일치 |
| 같은 업무 재실행 | in_progress | 4/4 | 1건 | 달라짐 |
| 두 번째 복원 | open | 0건 | 0건 | 일치 |

[호스트 검증](../vsai/arena/environments/vm_stack.py)은 저장한 스냅샷 네 개와 마지막 활성 디스크에서 각각 DB를 추출한다. 게스트가 보낸 SHA-256과 대조한 뒤 SQLite 무결성, 업무 상태, 세션, 요청 ID·처리자·메서드·경로·응답 코드·순서를 확인한다. 변경 대상의 상태와 갱신 시각 외에 다른 업무 필드, 사용자, 공지 데이터가 달라지면 중단한다. 세션 값이나 DB 파일은 실행 결과에 남기지 않는다.

첫 개발 실행에서 Python 의존성이 빠져 기동이 중단됐다. 이를 보완한 후 로그인 감사 기록의 처리자를 잘못 가정한 문제를 확인했다. 기존 서버는 요청이 들어올 때의 쿠키로 처리자를 결정한다. 로그인 자체는 익명이고 이후 세 요청만 소유자다. [반례 검사](../tests/arena/test_vm_stack.py)는 누락, 잘못된 처리자, 저장 불일치와 복원 실패 등을 검증한다.

`c2259fb` Git 추출본에서 준비부터 종료 후 대조까지 17.87초가 걸렸다. 같은 합성 업무를 두 번 반복한 결과다. 독립된 두 앱 환경, React 화면, 브라우저 관측, 실제 보안 판단 성능은 아직 이 검사로 확인할 수 없다.
