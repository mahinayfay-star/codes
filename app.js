/*
 * app.js - replaces the inline onclick/onsubmit handlers that the original
 * pages used, so the Content-Security-Policy can forbid inline event handlers.
 * Usage:  <form data-confirm="Are you sure?"> ... </form>
 */
document.addEventListener('submit', function (event) {
    var form = event.target;
    var message = form && form.getAttribute ? form.getAttribute('data-confirm') : null;
    if (message && !window.confirm(message)) {
        event.preventDefault();
    }
});
