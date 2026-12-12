# Security policy

Directory Admin Center manages Active Directory with administrator rights, so security problems in it matter. Thank you for reporting them responsibly.

## Reporting a vulnerability

**Please don't open a public issue for security problems.**

Report it privately through GitHub instead: open the repository's **Security** tab and choose **Report a vulnerability**. Include:

- what an attacker can do, and what access they need first (network access only, a signed-in operator, a local console user, an SSO user…);
- steps to reproduce, and the version or commit you tested;
- whether the DC was Samba or Windows Server, if it matters.

You should get a first answer within a week. Once a fix is released, the advisory is published with credit to you unless you'd rather stay anonymous.

## Supported versions

Only the latest release and the `main` branch get security fixes.

## Scope

In scope: the web console (backend API and frontend), the Docker image, and the scripts it installs on domain controllers (for example the SYSVOL replication job).

Out of scope:

- the lab compose file (`docker-compose.lab.yml`), which is deliberately insecure (privileged containers, root SSH with known passwords) and only for evaluation;
- problems that need an attacker to already be a Domain Admin or to control the console's data volume;
- missing hardening that the README already tells you to add yourself, such as putting the console behind a VPN or a reverse proxy with MFA.

## Hardening reminders

- Change the first-run **Admin / admin** password immediately. Until you do, anyone who can reach the console can set it.
- Keep the console on your admin network. Don't expose it to the internet.
- Turn on TLS verification for your DCs (Settings → Domain controllers) once their CA is imported.
- Back up the data volume. It holds the encryption key (`secret.key`) for every stored secret.
