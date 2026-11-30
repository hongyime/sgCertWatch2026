import test from "node:test";
import assert from "node:assert/strict";
import { PostgreSqlContainer } from "@testcontainers/postgresql";
import pg from "pg";

// Integration: real PostgreSQL 17 via Testcontainers (not a mock).
test("PostgreSQL 17 container: real DDL + DML + transaction rollback", async (t) => {
  if (process.env.SKIP_TESTCONTAINERS === "1") { t.skip("SKIP_TESTCONTAINERS=1"); return; }
  const container = await new PostgreSqlContainer("postgres:17").start();
  try {
    const client = new pg.Client({ connectionString: container.getConnectionUri() });
    await client.connect();
    try {
      await client.query("create table t (id serial primary key, name text not null)");
      await client.query("insert into t (name) values ($1)", ["sg"]);
      const { rows } = await client.query("select name from t where id=1");
      assert.equal(rows[0].name, "sg");
      // real transaction rollback
      await client.query("begin");
      await client.query("insert into t (name) values ('rollback-me')");
      await client.query("rollback");
      const count = (await client.query("select count(*)::int as n from t")).rows[0].n;
      assert.equal(count, 1);
    } finally { await client.end(); }
  } finally { await container.stop(); }
});
