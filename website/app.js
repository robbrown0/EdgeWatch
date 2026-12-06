document.querySelectorAll('[role="tablist"]').forEach(list => {
  const tabs = Array.from(list.querySelectorAll('[role="tab"]'));
  function activate(tab) {
    tabs.forEach(item => {
      const selected = item === tab;
      item.setAttribute('aria-selected', String(selected));
      item.tabIndex = selected ? 0 : -1;
      document.getElementById(item.getAttribute('aria-controls')).hidden = !selected;
    });
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activate(tab));
    tab.addEventListener('keydown', event => {
      let next;
      if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
      if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      if (next === undefined) return;
      event.preventDefault();
      activate(tabs[next]);
      tabs[next].focus();
    });
  });
});
let toastTimer;
document.querySelectorAll('.copy-button').forEach(button => {
  button.addEventListener('click', async () => {
    const code = button.closest('.code-block').querySelector('code');
    const toast = document.querySelector('.toast');
    try {
      await navigator.clipboard.writeText(code.textContent);
      toast.textContent = 'Commands copied to clipboard';
      button.textContent = 'Copied';
      setTimeout(() => { button.textContent = 'Copy'; }, 2200);
    } catch {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(code);
      selection.removeAllRanges();
      selection.addRange(range);
      toast.textContent = 'Select and copy the highlighted commands';
    }
    toast.classList.add('visible');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove('visible'), 3000);
  });
});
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
    submit.disabled = true;
    status.textContent = 'Sending…';
    status.className = 'form-status';
    try {
      const response = await fetch('/api/v1/contact', {
        method: 'POST', credentials: 'omit',
        headers: {'Accept':'application/json', 'Content-Type':'application/json'},
        body: JSON.stringify(Object.fromEntries(new FormData(form).entries()))
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(result.error || 'The message could not be sent. Please try again.');
      form.reset(); resetTime();
      status.textContent = 'Message sent. Thank you.';
      status.classList.add('success');
    } catch (error) {
      status.textContent = error.message || 'The message could not be sent. Please try again.';
      status.classList.add('error');
    } finally { submit.disabled = false; }
  });
}
