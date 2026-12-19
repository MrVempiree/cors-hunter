# Security Policy

## Authorised use only

cors-hunter is a security testing tool. Use it only on systems you own
or have explicit, written permission to test (for example, an in-scope
bug-bounty target). Unauthorised scanning may be illegal in your
jurisdiction. The author accepts no liability for misuse.

The tool sends read-only GET/OPTIONS requests with test `Origin`
headers. It never sends credentials, never follows redirects, and only
accepts `http://`/`https://` targets.

## Reporting a vulnerability

If you find a security issue in cors-hunter itself, please open a
GitHub issue on the repository or contact the maintainer,
Lavish Gangwar (https://github.com/MrVempiree). Do not include real
credentials or private target data in reports.
