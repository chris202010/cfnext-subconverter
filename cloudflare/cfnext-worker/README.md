# CFNext Cloudflare Worker

This Worker deploys only the CFNext Clash YAML adapter (`POST /api/cfnext`).
It does not include the Next.js Web UI, accounts, short links, or uploads.

## Deploy

```bash
cd cloudflare/cfnext-worker
npm install
npx wrangler secret put CFNEXT_CONVERTER_TOKEN
npm run deploy
```

Then set CFNext's converter URL to:

```text
https://<worker-domain>/api/cfnext?token=<CFNEXT_CONVERTER_TOKEN>
```

`CFNEXT_CONFIG_URL` is set in `wrangler.toml`. Change it there if you want a
different ACL4SSR INI config.
