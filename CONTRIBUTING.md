# Contributing

Thanks for helping. Bug reports, fixes and features are all welcome.

## Before you start

- **Bugs:** open an issue with steps to reproduce, what you expected and what happened. Say whether your DCs are Samba (and which version) or Windows Server.
- **Features:** open an issue first for anything bigger than a small fix, so we can agree on the approach before you spend time on it.
- **Security problems:** don't open an issue. See [SECURITY.md](SECURITY.md).

## Setting up

You need Docker. The lab compose file starts throw-away Samba DCs for the `lab.test` domain:

```powershell
docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d --build
```

Then open https://localhost:8443 and sign in as `Administrator` with the lab password from `docker-compose.lab.yml`.

To work on the frontend with hot reload against that running backend:

```powershell
cd frontend; npm install; $env:API_TARGET="https://localhost:8443"; npx vite
```

The frontend is TypeScript in strict mode. Run `npm run typecheck` before you commit. Shared shapes (the signed-in user, DCs, directory entries, certificates) are in `frontend/src/types.ts`; give each API response a small interface where the page uses it, rather than `any`.

The backend is FastAPI in `backend/app` (API docs at `/api/docs` when the container has `API_DOCS=1`). Rebuild the image to test backend changes:

```powershell
docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d --build adac
```

**Never test against a production domain.** Use the lab, or a domain you can afford to break.

## Guidelines

- **Changes run as the signed-in user.** Directory changes go over LDAP with the user's own credentials, so AD's permissions and auditing apply. Use the service account only for local and SSO users, as the existing code does.
- **Every write needs a permission.** Add new routes to `backend/app/permissions.py`. Unmapped writes are denied by default for local and SSO users.
- **Audit every change** with `audit(...)`, including failures.
- **Never put secrets on a command line.** Pass passwords to remote commands on stdin, and quote everything else (`shlex.quote` for shell, `_psq` for PowerShell).
- **Check before changing, and say what will happen.** Destructive actions get a preview or a confirmation, and the result says exactly what was done.
- **UI text is plain English.** Explain what a setting does and what happens next, without jargon where a plain word works.
- **Layouts must work at narrow widths.** Check pages at 700 px with the menu open: rows of buttons should wrap, grids should use `repeat(auto-fit, minmax(…))`, and tables scroll sideways rather than squeeze.

## Pull requests

- Keep each pull request to one change, and describe what it does and how you tested it.
- CI must pass: the frontend type check and build, the backend lint and the Docker image health check.
- Update the README when you add or change a feature.
