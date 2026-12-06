# AUTO-Garage — Cloudflare Worker

Important: upload the CONTENTS of this folder to the ROOT of the GitHub repository. Do not upload the enclosing folder `auto-garage-fixed`.

## Cloudflare Workers Builds
- Root directory: `/` (repository root)
- Build command: `npm install`
- Deploy command: `npx wrangler deploy`
- Do not set a static output directory. The `wrangler.toml` file defines `./public` as the static assets directory.

## Required setup before using the app
1. In Cloudflare, create a D1 database named `auto-garage-db`.
2. In Worker settings > Bindings, add a D1 database binding named `DB` and select `auto-garage-db`.
3. Run the contents of `schema.sql` in that D1 database using the D1 Console.
4. In Worker settings > Variables and Secrets, add secrets `SESSION_SECRET` and `SETUP_KEY` (use long, random values).
5. Deploy again and open the Worker URL. Use the setup key to create the first founder account.

The app cannot log in or save records until D1 and the two secrets are configured.
