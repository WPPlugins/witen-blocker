/* Witen admin controls. Loaded in the footer on Witen screens only. */
(function () {
    'use strict';
    document.querySelectorAll('.witen-cat-toggle').forEach(function (button) {
        button.addEventListener('click', function () {
            var category = this.dataset.cat;
            var state = this.dataset.state;
            document.querySelectorAll('.bot-row').forEach(function (row) {
                if (row.dataset.cat === category) {
                    row.querySelectorAll('.bot-state-select').forEach(function (select) {
                        select.value = state;
                    });
                }
            });
        });
    });
    ['witen-select-all', 'witen-select-all-wl'].forEach(function (id) {
        var toggle = document.getElementById(id);
        if (!toggle || !toggle.form) {
            return;
        }
        toggle.addEventListener('change', function () {
            var checked = this.checked;
            this.form.querySelectorAll('input[name="ips[]"]').forEach(function (input) {
                input.checked = checked;
            });
        });
    });
}());
