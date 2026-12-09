/* Login and registration forms. One script serves both pages. */

const form = document.getElementById('auth-form');
const alertBox = document.getElementById('auth-alert');
const submit = document.getElementById('auth-submit');
const isRegister = document.body.dataset.page === 'register';

function showError(message) {
  alertBox.textContent = message;
  alertBox.className = 'alert error';
}

// Show/hide a password without changing the submitted value.
document.querySelectorAll('.password-toggle').forEach((toggle) => {
  toggle.addEventListener('click', () => {
    const input = document.getElementById(toggle.dataset.target);
    const reveal = input.type === 'password';
    input.type = reveal ? 'text' : 'password';
    toggle.textContent = reveal ? 'Hide' : 'Show';
    toggle.setAttribute('aria-pressed', String(reveal));
    toggle.setAttribute('aria-label', reveal ? 'Hide password' : 'Show password');
    input.focus();
  });
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  alertBox.className = 'alert error hidden';
  const username = document.getElementById('username').value.trim();
  const password = document.getElementById('password').value;
  const confirmation = document.getElementById('confirm-password');

  if (isRegister && confirmation && password !== confirmation.value) {
    showError('The two passwords do not match.');
    return;
  }
  submit.disabled = true;
  submit.textContent = isRegister ? 'Creating account…' : 'Signing in…';
  try {
    await api(isRegister ? '/api/auth/register' : '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        password,
        remember: !isRegister && Boolean(document.getElementById('remember')?.checked),
      }),
    });
    window.location.href = '/dashboard';
  } catch (error) {
    showError(error.message);
    submit.disabled = false;
    submit.textContent = isRegister ? 'Create account' : 'Sign in';
  }
});
