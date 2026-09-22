/* Start the comment form timer when the rendered page becomes usable. */
(function () {
    'use strict';
    document.querySelectorAll('input[name="witen_ts"]').forEach(function (input) {
        input.value = Date.now();
    });
}());
