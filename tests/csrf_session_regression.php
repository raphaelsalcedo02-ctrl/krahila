<?php

declare(strict_types=1);

$temporarySessionDirectory = sys_get_temp_dir()
    . DIRECTORY_SEPARATOR
    . 'krahila-csrf-regression-' . bin2hex(random_bytes(6));

if (!mkdir($temporarySessionDirectory, 0700, true)) {
    fwrite(STDERR, "FAIL: unable to create isolated session directory\n");
    exit(1);
}

session_save_path($temporarySessionDirectory);
session_id('krahila-csrf-regression');
session_start();

require_once __DIR__ . '/../app/security.php';

$failures = [];

function checkRegression(bool $condition, string $message): void
{
    global $failures;

    if (!$condition) {
        $failures[] = $message;
        fwrite(STDERR, "FAIL: {$message}\n");
        return;
    }

    fwrite(STDOUT, "PASS: {$message}\n");
}

$token = generateCsrfToken();
checkRegression(
    preg_match('/^[a-f0-9]{64}$/', $token) === 1,
    'CSRF token is a 256-bit hexadecimal value'
);
checkRegression(
    verifyCsrfToken($token),
    'the session accepts its generated CSRF token'
);
checkRegression(
    !verifyCsrfToken(null),
    'a missing CSRF token is rejected'
);
checkRegression(
    !verifyCsrfToken(''),
    'an empty CSRF token is rejected'
);
checkRegression(
    !verifyCsrfToken(str_repeat('0', 64)),
    'a different CSRF token is rejected'
);

session_write_close();
session_id('krahila-csrf-regression');
session_start();

checkRegression(
    verifyCsrfToken($token),
    'the CSRF token remains valid after reopening the same session'
);

session_write_close();

$sessionFile = $temporarySessionDirectory
    . DIRECTORY_SEPARATOR
    . 'sess_krahila-csrf-regression';

if (is_file($sessionFile)) {
    unlink($sessionFile);
}
rmdir($temporarySessionDirectory);

if ($failures !== []) {
    fwrite(STDERR, count($failures) . " regression check(s) failed.\n");
    exit(1);
}

fwrite(STDOUT, "All CSRF/session regression checks passed.\n");
