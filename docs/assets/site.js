const byId = (id) => document.getElementById(id);

function menu(open) {
  byId('nav').classList.toggle('open', open);
  byId('menu').setAttribute('aria-expanded', String(open));
}
byId('menu').onclick = () => menu(!byId('nav').classList.contains('open'));
byId('nav').onclick = () => menu(false);
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && byId('nav').classList.contains('open')) {
    menu(false);
    byId('menu').focus();
  }
});

function openManual() {
  if (location.hash === '#manual') byId('manual').open = true;
}
openManual();
window.addEventListener('hashchange', openManual);
document.querySelector('a[href="#manual"]').onclick = () => {
  byId('manual').open = true;
};

const promptText = byId('prompt');
const copy = byId('copy');
const agents = document.querySelector('.agents');
agents.hidden = false;
copy.hidden = false;
let timer;
for (const button of agents.children) {
  button.onclick = () => {
    for (const option of agents.children) option.setAttribute('aria-pressed', String(option === button));
    promptText.querySelector('span').textContent = button.dataset.agent;
    copy.querySelector('span').textContent = 'Copy prompt';
    byId('fallback').hidden = true;
  };
}
copy.onclick = async () => {
  try {
    await navigator.clipboard.writeText(promptText.innerText.trim());
    byId('fallback').hidden = true;
    copy.querySelector('span').textContent = 'Copied!';
    clearTimeout(timer);
    timer = setTimeout(() => {
      copy.querySelector('span').textContent = 'Copy prompt';
    }, 2500);
  } catch {
    window.getSelection()?.selectAllChildren(promptText);
    byId('fallback').hidden = false;
  }
};

function showResult(message) {
  byId('decision').hidden = Boolean(message);
  byId('outcome').hidden = !message;
  byId('outcome').querySelector('p').textContent = message;
  byId(message ? 'again' : 'approve').focus({ preventScroll: true });
}
byId('decision').hidden = false;
byId('approve').onclick = () => showResult('Approved · Configuration test passed. Exit code 0.');
byId('deny').onclick = () => showResult('Denied · No command ran.');
byId('again').onclick = () => showResult('');
