# Directory structure

```
BYOID/
├── README.md
├── LICENSE               # Apache-2.0
├── ROADMAP.md            # milestone-linked roadmap
├── DECISIONS.md          # BYOID decision log
├── .env.example          # optional live OAuth / rholo settings
├── .github/workflows/    # GitHub Pages static demo deployment
├── config/
│   └── oauth-clients.json # static OAuth client registry (BYOID as provider)
├── docs/
│   ├── architecture.md
│   ├── contracts.md      # Rholang contract plan and FreeTrust extension point
│   ├── did-method.md
│   ├── factors.md        # rules: factors, points, ladder, human declaration, recovery
│   ├── notary.md         # notary receipt, finality and time spec (draft, #22)
│   ├── oauth.md          # Google/GitHub/Facebook/Apple live setup
│   ├── oauth-provider.md # Connect with BYOID: OAuth/OIDC provider, trust rating
│   ├── rev-proofs.md     # REV proof card format and lookup
│   └── deploy-rhobot.md  # production server, TLS, secret handling
├── public/               # browser wallet, verifier, shared DID model
│   ├── index.html
│   ├── connect.html      # Connect with BYOID consent page (/oauth/authorize)
│   ├── app.js
│   ├── connect.js        # external module: assess, sign consent, approve/deny
│   ├── shared.js
│   ├── provider-catalog.js
│   ├── nodes.js          # r-wallet-style rnode list / custom node storage
│   ├── rev-proof.js      # REV proof-card signing and verification
│   ├── card-request.js   # Card requests from apps with their own REV key
│   ├── static-mode.js    # browser backend: live rholo writes for Pages
│   ├── rholo-web.js      # deploy signing / tuple-space client for browsers
│   ├── vendor/           # bundled MIT crypto (noble curves/hashes, bs58)
│   └── styles.css
├── src/                  # Node server, rholo client, OAuth adapters
│   ├── oauth.js          # OAuth/OIDC provider: clients, consents, codes, tokens
│   ├── oauth-routes.js   # HTTP routes for discovery, JWKS, authorize, assess/token
│   ├── factor-value.js   # what a factor is worth (account age, activity)
│   └── trust.js          # server-computed trust rating and factor rules
├── test/                 # node:test unit tests
│   ├── trust.test.js     # rating ladder, factor rules, demo/REV evidence
│   └── oauth-provider.test.js # authorize/assess/approve/deny/token flows
├── scripts/              # OAuth readiness, deploy, and registry tools
├── deploy/               # systemd / nginx / production env assets
├── contracts/            # Rholang proof registry + deployment metadata
└── examples/
    └── connect-demo/     # dependency-free sample relying app (npm run example:connect)
```
