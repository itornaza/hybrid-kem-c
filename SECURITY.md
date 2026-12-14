# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability
reporting: open the repository's **Security** tab and choose **Report a
vulnerability**. Do not open a public issue for a security problem.

Include the affected commit or tag, the steps to reproduce, and the impact you
expect.

## Supported versions

Only the latest tag on `master` receives fixes.

## Scope

In scope: the X-Wing library in `include/` and `src/`, for example wrong
outputs, secrets that are not wiped, or memory-safety bugs.

Out of scope: the test programs in `tests/`, and the educational ML-KEM-768,
which is not constant-time and not for production use (see
[README.md](README.md)).

This library has not had an independent security audit.
