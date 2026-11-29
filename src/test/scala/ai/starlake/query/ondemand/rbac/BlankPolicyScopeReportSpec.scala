package ai.starlake.query.ondemand.rbac

import ai.starlake.query.model.Tenant
import ai.starlake.query.ondemand.state.{
  InMemoryControlPlaneStore,
  RbacRole,
  RoleColumnPolicy,
  RoleRowPolicy
}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.file.{Files, Paths}

/** Stored row and column policies whose catalog, schema or table is blank after trim match no
  * table: each is reported at boot, naming tenant, role and policy id only.
  */
class BlankPolicyScopeReportSpec extends AnyFlatSpec with Matchers:

  private val analyst = RbacRole("r-1", "acme", "analyst")
  private val other   = RbacRole("r-2", "globex", "auditor")

  "lines" should "name the tenant, the role and the policy id of each blank scope, and nothing else" in {
    val lines = BlankPolicyScopeReport.lines(
      List(analyst, other),
      List(
        RoleColumnPolicy("c-1", "r-2", "*", "  ", "accounts", "email", "mask", Some("'TOPSECRET'")),
        RoleColumnPolicy("c-2", "r-2", "*", "main", "accounts", "phone", "deny", None)
      ),
      List(
        RoleRowPolicy("rp-1", "r-1", "*", "main", "\t", "region = 'HIDDEN'"),
        RoleRowPolicy("rp-2", "r-1", "", "main", "orders", "region = 'HIDDEN'"),
        RoleRowPolicy("rp-3", "r-1", "*", "main", "invoices", "region = 'HIDDEN'")
      )
    )
    lines.size shouldBe 3
    lines.foreach(_ should startWith("WARN: tenant '"))
    lines.exists(l =>
      l.contains("tenant 'acme' role 'analyst'") && l.contains("row policy rp-1") &&
        l.contains("tableName")
    ) shouldBe true
    lines.exists(l => l.contains("row policy rp-2") && l.contains("catalogName")) shouldBe true
    lines.exists(l =>
      l.contains("tenant 'globex' role 'auditor'") && l.contains("column policy c-1") &&
        l.contains("schemaName")
    ) shouldBe true
    val all = lines.mkString("\n")
    all should not include "TOPSECRET"
    all should not include "HIDDEN"
    all should not include "accounts"
    all should not include "orders"
    all should not include "rp-3"
    all should not include "c-2"
  }

  "linesOf" should "read every tenant's roles from the store" in {
    val store = new InMemoryControlPlaneStore()
    store.upsertTenant(Tenant("acme"))
    store.upsertRole(analyst)
    store.insertRowPolicy(RoleRowPolicy("rp-1", "r-1", "*", "   ", "docs", "id = 1"))
    store.insertRowPolicy(RoleRowPolicy("rp-2", "r-1", "*", "main", "docs", "id = 1"))
    store.insertColumnPolicy(
      RoleColumnPolicy("c-1", "r-1", "*", "main", " ", "secret", "mask", Some("'x'"))
    )
    BlankPolicyScopeReport.linesOf(store).size shouldBe 2
  }

  it should "run at every boot" in {
    val main = new String(
      Files.readAllBytes(Paths.get("src/main/scala/ai/starlake/query/Main.scala")),
      java.nio.charset.StandardCharsets.UTF_8
    )
    main should include("BlankPolicyScopeReport.report(store)")
  }
