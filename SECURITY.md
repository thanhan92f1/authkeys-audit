# Security policy

Only the latest released version receives fixes.

Please do **not** open a public issue for security problems. Report them
privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/authkeys-audit/security/advisories/new).

authkeys-audit is a read-only, defensive tool. A key or option that it
reports as harmless while sshd would grant more access than shown, crashes,
or hangs on crafted input are considered security issues. Redact host names
and comments before sending samples.
