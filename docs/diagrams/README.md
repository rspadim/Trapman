# README diagrams

Rendered images embedded in the root README, with their Mermaid sources
kept alongside so they can be regenerated:

| PNG | Source |
|---|---|
| `maze-flow.png` | `maze-flow.mmd` |
| `architecture.png` | `architecture.mmd` |
| `cloudflare-deploy.png` | `cloudflare-deploy.mmd` |

Regenerate after editing a `.mmd` (requires `@mermaid-js/mermaid-cli`):

```bash
for n in maze-flow architecture cloudflare-deploy; do
  mmdc -i docs/diagrams/$n.mmd -o docs/diagrams/$n.png -s 2
done
```
