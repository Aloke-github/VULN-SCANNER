# Contributing to RASK

1. Create a branch and keep changes limited to their stated purpose.
2. Do not commit `data/workspace.json`, backup data, secrets, credentials, `node_modules`, caches, installed runtimes, or build outputs.
3. Add a controlled, local test with positive and negative cases for scanner changes. Prefer deterministic checks, bounded request budgets and explicit coverage statuses.
4. Run `npm ci`, `npm test`, and `npm run build` inside `desktop`.
5. Open a pull request with a summary, verification results, and remaining limitations.

Legacy Python modules need individual validation before integration. Results must distinguish observations, candidates, and confirmed findings.
