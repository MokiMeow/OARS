# Testing Strategy

## Test Principles

- Security and correctness before feature velocity.
- Deterministic verification for all cryptographic behavior.
- Production-like environments for reliability tests.

## Test Layers

1. Unit Tests
- Policy rule evaluation correctness
- Receipt canonicalization and signing logic
- Approval state transitions

2. Integration Tests
- End-to-end action mediation flow
- Connector execution paths and error handling
- Evidence pipeline transformation and mapping

3. Contract Tests
- API compatibility and versioning behavior
- Connector interface behavior
- Receipt schema backward compatibility
- Open profile conformance checks (`npm run conformance`)

### Optional PostgreSQL Integration Tests

- Postgres-backed integration tests are available but skipped by default.
- Run them with `npm run test:docker` using a local Docker Engine and the Docker CLI.
  Each suite starts the official `postgres:16-alpine` image, binds a dynamic port
  on IPv4 loopback, configures SCRAM-SHA-256 for TCP clients and waits for
  an authenticated SQL query. A fixture gets its
  own password and container ID. The suite stops its container on completion.
  An interrupted run has a ten-minute container lifetime and automatic removal.
- For an existing disposable local cluster, set `OARS_TEST_POSTGRES_URL` to a
  PostgreSQL connection URL such as `postgres://fixture@127.0.0.1:55432/postgres`
  and run `npm test -- tests/postgres-api.test.ts tests/backplane-postgres-api.test.ts`.
  The URL requires a literal loopback address, an explicit port and the
  `postgres` maintenance database. Use a fixture role with `CREATEDB`.
  Each test creates a fresh database and drops it after closing its connection
  pools. If the runner is forcibly stopped, a generated `oars_test_*`
  database can remain in the disposable cluster.

4. Security Tests
- Authentication and authorization bypass attempts
- Input validation fuzz tests
- Key handling and secret exposure tests
- mTLS workload identity enforcement tests for service-to-service calls

5. Performance Tests
- Policy decision latency under load
- Receipt write throughput and verification latency
- Burst traffic resilience
- Automated smoke benchmark via `npm run perf:smoke` with configurable p95 threshold

6. Reliability Tests
- Service restart and failover tests
- Queue backpressure handling
- Regional failover simulation
- Backup creation and restore validation tests
- Disaster recovery drill evidence report generation checks

7. Compliance Validation Tests
- Evidence completeness checks
- Control mapping consistency tests
- Bundle signature and integrity checks

## Environment Matrix

- Local developer environment
- CI ephemeral test environment
- Shared staging environment
- Pre-production environment mirroring production topology

## Quality Gates

- Unit/integration pass rate: `100%` required for merge
- Critical security findings: `0` open for release
- Performance regression threshold: less than `5%` on key paths
- Evidence integrity failures: `0` tolerated

## Local Verification Commands

- `npm run security:check` (audit + typecheck + unit/integration suite)
- `npm run release:gate` (full build/test/perf/conformance gate)

## Release Readiness Checklist

- Test coverage targets achieved
- Penetration test reviewed and remediated
- SLO burn-in complete
- Incident drills completed and documented
