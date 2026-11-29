# Dependency audit

On 29 November 2026, npm 11.16.0 reported zero advisories against both the complete lockfile and the production dependency set. Recheck the current advisory database with the commands below.

```sh
npm ci
npm audit --audit-level=moderate
npm audit --omit=dev --audit-level=moderate
```

The preceding lockfile at `5cfa4c1` returned six moderate package findings. The archive tools in the Testcontainers development dependency tree pulled in affected versions of glob and minimatch. The dependency audit was the failing step in the hosted run. [GitHub Actions run](https://github.com/MokiMeow/OARS/actions/runs/42343592816) · [glob advisory](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4) · [minimatch advisory](https://github.com/advisories/GHSA-g3hv-75wg-m249)

OARS used Testcontainers only to launch PostgreSQL for two integration suites. The fixture now calls the Docker CLI directly, runs the same PostgreSQL image on a loopback port, checks SQL readiness and stops the container by ID. Removing the dependency dropped 159 lockfile entries. All retained packages kept their versions and integrity digests. The full CI audit still fails at moderate severity. [Testing strategy](../06-delivery/testing-strategy.md) · [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)
