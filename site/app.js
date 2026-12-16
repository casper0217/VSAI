const el = id => document.getElementById(id);
const menu = document.querySelector('.menu');
function setMenu(open) {
  menu.setAttribute('aria-expanded', String(open));
  el('nav').classList.toggle('open', open);
}
menu.addEventListener('click', () => setMenu(menu.getAttribute('aria-expanded') !== 'true'));
document.addEventListener('click', e => { if (!menu.contains(e.target)) setMenu(false); });
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
    setMenu(false);
    menu.focus();
  }
});

function selectGroup(name, update) {
  const buttons = document.querySelectorAll('[data-' + name + ']');
  for (const button of buttons) {
    button.addEventListener('click', () => {
      buttons.forEach(b => b.setAttribute('aria-pressed', String(b === button)));
      update(Number(button.dataset[name]));
    });
  }
}
const booking = [
  ['승인을 기다리는 예약', '승인 대기', 'pending', '예약자', '예약 요청이 저장됐습니다. 승인 여부는 다음 기록에서 확인합니다.'],
  ['관리자가 승인한 예약', '승인 완료', 'approved', '승인 담당자', '화면과 DB가 승인 상태로 바뀌었습니다. 감사 기록에서 승인 주체도 대조합니다.'],
  ['예약 취소 후 다시 열린 시간대', '취소 완료', 'cancelled', '예약자', '취소된 예약을 확인하고 같은 시간대를 다시 예약할 수 있는지 살펴봅니다.']
];
selectGroup('step', index => {
  ['stepTitle', 'screen', 'state', 'actor', 'stepNote'].forEach((id, i) => {
    el(id).textContent = booking[index][i];
  });
});
const metrics = [
  [8, 8, 10, '한국어 채점 오류 두 건을 보정하자 두 조건 모두 8건을 맞혔습니다. 과거 경험을 추가해 얻은 정확도 향상은 확인되지 않았습니다.'],
  [8, 6, 10, '자동 채점기는 경험을 추가한 조건에서 필드명 team_id와 잘못된 주장을 반박하는 표현을 오류로 처리했습니다. 두 건 모두 수동 검토에서 정답으로 바뀌었습니다.'],
  [11627, 23378, 25000, '과제 10건에 들어간 입력 토큰이 11,751개 늘었습니다. 막대의 전체 길이는 25,000토큰입니다.']
];
selectGroup('metric', index => {
  const values = metrics[index];
  ['B', 'D'].forEach((arm, i) => {
    el('val'+arm).textContent = index===2 ? values[i].toLocaleString('ko-KR') : values[i]+' / 10';
    el('bar'+arm).style.width = 100*values[i]/values[2]+'%';
  });
  el('finding').textContent = values[3];
});
