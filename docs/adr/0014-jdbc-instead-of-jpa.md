# ADR-0014: Database stores use JDBC, not JPA

**Status:** Accepted
**Date:** 2026-12-28

## Context

The roadmap planned a JPA module. The stores are eight small tables, read by primary key. Their hard requirement is that
a code or refresh token can be redeemed only once, by any instance, even when the surrounding request fails later.

## Decision

`tokido-identity-jdbc` uses plain JDBC. It takes a `DataSource` and has no other dependency. Every statement runs on its
own connection and commits at once.

## Consequences

- Redemption is one conditional `UPDATE` with a row-count check; no entity cache or flush order to reason about.
- It works in applications with or without Hibernate, does not interfere with their entity scan, and suits native images.
- Revocations survive even if the application rolls back its own transaction.
- We write the SQL by hand and test it on PostgreSQL and H2. Other databases may work but are untested.
