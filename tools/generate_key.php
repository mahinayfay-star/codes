<?php
// Prints a new random 256-bit key for APP_ENC_KEY.   usage: php tools/generate_key.php
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
echo "APP_ENC_KEY=" . base64_encode(random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES)) . PHP_EOL;
echo "Put this line in your .env file. Keep a safe copy: data encrypted with it cannot be read without it." . PHP_EOL;
