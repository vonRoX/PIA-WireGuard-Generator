/** The handful of DOM helpers every screen shares. */

/** @param {string} id */
export const $ = (id) => document.getElementById(id);

export function makeOption(value, text, disabled = false) {
  const option = document.createElement('option');
  option.value = value;
  option.textContent = text;
  option.disabled = disabled;
  return option;
}

export function setBusy(button, busy) {
  button.disabled = busy;
  button.setAttribute('aria-busy', String(busy));
  button.querySelector('.btn__label').hidden = busy;
  button.querySelector('.spinner').hidden = !busy;
}

/**
 * @param {HTMLElement} box
 * @param {import('./core/errors.js').AppError} error
 * @param {string} [tone]
 */
export function showError(box, error, tone = 'error') {
  showAlert(box, tone, error.message);

  const details = box.querySelector('.alert__details');
  if (!details) return;

  if (error.detail) {
    details.querySelector('pre').textContent = error.detail;
    details.hidden = false;
    details.open = false;
  } else {
    details.hidden = true;
  }
}

/**
 * @param {HTMLElement} box
 * @param {'error'|'warn'|'info'|'success'} tone
 * @param {string} message
 */
export function showAlert(box, tone, message) {
  box.className = `alert alert--${tone}`;
  box.querySelector('.alert__message').textContent = message;

  const details = box.querySelector('.alert__details');
  if (details) details.hidden = true;

  box.hidden = false;
  // Messages sit below what caused them, which can be past the end of a small
  // window. A frame later, because the caller is still changing the layout.
  requestAnimationFrame(() => box.scrollIntoView({ block: 'nearest' }));
}

export function hide(box) {
  box.hidden = true;
}
