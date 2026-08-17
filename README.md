# Neon Network

Control plane, signed resolver, edge proxy and management panel for the private `neon://` namespace.

## Security model

- Reading sites is public to Neon Browser users; publishing requires an owner-created account.
- Passwords use Argon2id and temporary credentials must be changed on first login.
- Resolver responses are signed with Ed25519.
- Public origins are rejected when they resolve to loopback, link-local or private networks. Use Neon Tunnel instead.
- `.neon` is owner-only. Regular accounts can hold three active names.

## Local development

1. Copy `.env.example` to `.env` and create `secrets/db_password` with the same database password.
2. Set a one-time `OWNER_INITIAL_PASSWORD` of at least 12 characters.
3. Run `docker compose up --build --wait`.
4. Open `http://127.0.0.1:3030` for development. Production is exposed only through the configured ingress.

Never commit `.env`, `secrets/`, signing keys or database dumps.

## API

All stable endpoints are under `/v1`. `GET /v1/public-key` returns the current resolver key and `GET /v1/resolve/{hostname}` returns a signed resolution. The OpenAPI contract will be kept in `docs/openapi.yaml` as interfaces evolve.

## License

Mozilla Public License 2.0.
