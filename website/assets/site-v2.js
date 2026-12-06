'use strict';
const menuButton = document.querySelector('.menu-toggle');
const navigation = document.querySelector('#site-nav');
function closeMenu() {
  navigation?.classList.remove('open');
  menuButton?.setAttribute('aria-expanded', 'false');
}
menuButton?.addEventListener('click', () => {
  const open = menuButton.getAttribute('aria-expanded') !== 'true';
  menuButton.setAttribute('aria-expanded', String(open));
  navigation.classList.toggle('open', open);
});
navigation?.querySelectorAll('a').forEach(link => link.addEventListener('click', closeMenu));
document.addEventListener('keydown', event => { if (event.key === 'Escape') closeMenu(); });
document.addEventListener('click', event => { if (!event.target.closest('.nav-shell')) closeMenu(); });
window.addEventListener('resize', () => { if (window.innerWidth > 800) closeMenu(); });

for (const list of document.querySelectorAll('[role="tablist"]')) {
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  const activate = tab => {
    for (const item of tabs) {
      const active = item === tab;
      item.setAttribute('aria-selected', String(active));
      item.tabIndex = active ? 0 : -1;
      document.getElementById(item.getAttribute('aria-controls')).hidden = !active;
    }
    if (list.classList.contains('install-tabs')) {
      const sideLinks = document.querySelector('.docs-sidebar nav');
      if (sideLinks) sideLinks.hidden = tab.id !== 'tab-new';
    }
  };
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activate(tab));
    tab.addEventListener('keydown', event => {
      const vertical = list.getAttribute('aria-orientation') === 'vertical';
      let next;
      if (event.key === 'ArrowRight' || (vertical && event.key === 'ArrowDown')) next = (index + 1) % tabs.length;
      if (event.key === 'ArrowLeft' || (vertical && event.key === 'ArrowUp')) next = (index - 1 + tabs.length) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      if (next === undefined) return;
      event.preventDefault(); activate(tabs[next]); tabs[next].focus();
    });
  });
}
let toastTimer;
function notify(message) {
  const toast = document.querySelector('.toast');
  toast.textContent = message;
  toast.classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('visible'), 3200);
}
for (const button of document.querySelectorAll('[data-copy]')) {
  button.addEventListener('click', async () => {
    const block = button.closest('.code').querySelector('code');
    try {
      await navigator.clipboard.writeText(block.textContent);
      button.textContent = 'Copied';
      notify('Commands copied.');
      setTimeout(() => { button.textContent = 'Copy'; }, 2000);
    } catch {
      const range = document.createRange(); range.selectNodeContents(block);
      const selection = window.getSelection(); selection.removeAllRanges(); selection.addRange(range);
      notify('Commands selected. Copy them with your keyboard or browser.');
    }
  });
}
const detail = document.querySelector('#connection-detail');
const connections = {
  https: {title:'198.51.100.24', service:'HTTPS / TCP', process:'caddy', origin:'Observed network flow', identity:'Unknown', evidence:'Host socket observation'},
  dns: {title:'203.0.113.53', service:'DNS / UDP', process:'systemd-resolved', origin:'Local process', identity:'Not asserted', evidence:'Local process and socket'},
  tunnel: {title:'192.0.2.18', service:'WireGuard', process:'Unknown', origin:'Forwarded client', identity:'Unknown', evidence:'Limited tunnel evidence'}
};
for (const button of document.querySelectorAll('[data-inspect]')) {
  button.addEventListener('click', () => {
    const row = connections[button.dataset.inspect];
    document.querySelector('#detail-title').textContent = row.title;
    const dl = document.querySelector('#detail-content'); dl.replaceChildren();
    for (const [label, key] of [['Service','service'],['Local process','process'],['Flow origin','origin'],['Account identity','identity'],['Evidence','evidence']]) {
      const group = document.createElement('div');
      const term = document.createElement('dt'); term.textContent = label;
      const value = document.createElement('dd'); value.textContent = row[key];
      group.append(term, value); dl.append(group);
    }
    detail.showModal();
  });
}
detail?.querySelector('.dialog-close').addEventListener('click', () => detail.close());
detail?.addEventListener('click', event => { if (event.target === detail) { const rect = detail.getBoundingClientRect(); if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) detail.close(); } });

const form = document.querySelector('#contact-form');
if (form) {
  const status = document.querySelector('#contact-status');
  const startedAt = document.querySelector('#contact-started-at');
  const resetTime = () => { startedAt.value = String(Date.now()); };
  resetTime();
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!form.reportValidity()) return;
    const submit = form.querySelector('[type="submit"]');
    submit.disabled = true; status.textContent = 'Sending…'; status.className = '';
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20000);
    try {
      const response = await fetch('/api/v1/contact', {
        method:'POST', credentials:'omit', signal:controller.signal,
        headers:{'Accept':'application/json','Content-Type':'application/json'},
        body:JSON.stringify(Object.fromEntries(new FormData(form).entries()))
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(result.error || 'Your message could not be sent. Please try again.');
      form.reset(); resetTime(); status.textContent = 'Message sent. Thank you.'; status.className = 'form-success';
    } catch (error) {
      status.textContent = error.name === 'AbortError' ? 'The request timed out. Please try again.' : error.message || 'Your message could not be sent. Please try again.';
      status.className = 'form-error';
    } finally { clearTimeout(timeout); submit.disabled = false; }
  });
}
if (location.pathname === '/') {
  const oldAnchors = {'#platform':'/product/','#security':'/security/','#architecture':'/security/','#install':'/install/','#download':'/install/','#release':'/releases/','#contact':'/contact/'};
  if (oldAnchors[location.hash]) location.replace(oldAnchors[location.hash]);
}
