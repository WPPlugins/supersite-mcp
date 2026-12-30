        (function () {
            var removeKeyForm = document.getElementById('wprc-remove-key-form');
            if (removeKeyForm) {
                removeKeyForm.addEventListener('submit', function (event) {
                    if (!window.confirm('Remove the API key? The dashboard loses access to this site until you save a new key.')) {
                        event.preventDefault();
                    }
                });
            }

            var clearLogsForm = document.getElementById('wprc-clear-logs-form');
            if (clearLogsForm) {
                clearLogsForm.addEventListener('submit', function (event) {
                    if (!window.confirm('Clear the whole API activity log? This cannot be undone.')) {
                        event.preventDefault();
                    }
                });
            }

            var generateButton = document.getElementById('wprc-generate-key');
            var cryptoApi = window.crypto;
            if (generateButton && cryptoApi && cryptoApi.getRandomValues) {
                generateButton.hidden = false;
                generateButton.addEventListener('click', function () {
                    var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
                    var bytes = new Uint8Array(1);
                    var key = '';
                    while (key.length < 48) {
                        cryptoApi.getRandomValues(bytes);
                        // 248 is the largest multiple of 62 below 256; skipping
                        // higher bytes keeps every character equally likely.
                        if (bytes[0] < 248) {
                            key += alphabet.charAt(bytes[0] % 62);
                        }
                    }
                    var input = document.getElementById('wprc-api-key');
                    input.type = 'text';
                    input.value = key;
                    input.focus();
                    input.select();
                    document.getElementById('wprc-key-generated').hidden = false;
                });
            }

            var copyButton = document.getElementById('wprc-copy-site-address');
            if (copyButton && navigator.clipboard) {
                copyButton.hidden = false;
                copyButton.addEventListener('click', function () {
                    var address = document.getElementById('wprc-site-address').textContent;
                    navigator.clipboard.writeText(address).then(function () {
                        copyButton.textContent = 'Copied';
                        setTimeout(function () { copyButton.textContent = 'Copy'; }, 1500);
                    });
                });
            }

        })();
