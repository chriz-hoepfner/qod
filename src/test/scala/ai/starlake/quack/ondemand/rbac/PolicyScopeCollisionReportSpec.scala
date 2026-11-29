package ai.starlake.quack.ondemand.rbac

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.{
  InMemoryControlPlaneStore,
  RbacRole,
  RoleColumnPolicy,
  RoleRowPolicy
}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.file.{Files, Paths}

/** A role holding stored policies whose names DuckDB reads as one object (ASCII letters folded,
  * nothing else) has every one of them applied, its row policies combined with OR: each such role
  * is reported at boot, naming tenant, role and policy ids, never a predicate or a mask.
  */
class PolicyScopeCollisionReportSpec extends AnyFlatSpec with Matchers:

  private val analyst = RbacRole("r-1", "acme", "analyst")
  private val auditor = RbacRole("r-2", "globex", "auditor")

  "lines" should "name the tenant, the role and the ids of each set of colliding policies" in {
    val lines = PolicyScopeCollisionReport.lines(
      List(analyst, auditor),
      List(
        RoleColumnPolicy("c-1", "r-2", "*", "main", "users", "Email", "mask", Some("'TOPSECRET'")),
        RoleColumnPolicy("c-2", "r-2", "*", "MAIN", "users", "email", "deny", None),
        RoleColumnPolicy("c-3", "r-2", "*", "main", "users", "phone", "deny", None)
      ),
      List(
        RoleRowPolicy("rp-1", "r-1", "*", "Sales", "Orders", "true"),
        RoleRowPolicy("rp-2", "r-1", "*", "sales", "orders", "region = 'HIDDEN'"),
        RoleRowPolicy("rp-3", "r-1", "*", "sales", "lines", "true"),
        // Another role, or a non-ASCII letter of another case: no collision.
        RoleRowPolicy("rp-4", "r-2", "*", "sales", "orders", "true"),
        RoleRowPolicy("rp-5", "r-1", "*", "sales", "Clés", "true"),
        RoleRowPolicy("rp-6", "r-1", "*", "sales", "ClÉs", "true")
      )
    )
    lines.size shouldBe 2
    lines.foreach(_ should startWith("WARN: tenant '"))
    val row = lines.find(_.contains("row policies")).get
    row should include("tenant 'acme' role 'analyst'")
    row should include("rp-1")
    row should include("rp-2")
    row should include("OR")
    row should not include "rp-3"
    val col = lines.find(_.contains("column policies")).get
    col should include("tenant 'globex' role 'auditor'")
    col should include("c-1")
    col should include("c-2")
    col should not include "c-3"
    val all = lines.mkString("\n")
    all should not include "TOPSECRET"
    all should not include "HIDDEN"
    all should not include "rp-5"
  }

  "linesOf" should "read every tenant's roles from the store" in {
    val store = new InMemoryControlPlaneStore()
    store.upsertTenant(Tenant("acme"))
    store.upsertRole(analyst)
    store.insertRowPolicy(RoleRowPolicy("rp-1", "r-1", "*", "main", "T", "true"))
    store.insertRowPolicy(RoleRowPolicy("rp-2", "r-1", "*", "main", "t", "id = 1"))
    store.insertColumnPolicy(RoleColumnPolicy("c-1", "r-1", "*", "main", "t", "C", "deny", None))
    store.insertColumnPolicy(RoleColumnPolicy("c-2", "r-1", "*", "main", "t", "c", "deny", None))
    PolicyScopeCollisionReport.linesOf(store).size shouldBe 2
  }

  it should "run at every boot" in {
    val main = new String(
      Files.readAllBytes(Paths.get("src/main/scala/ai/starlake/quack/Main.scala")),
      java.nio.charset.StandardCharsets.UTF_8
    )
    main should include("PolicyScopeCollisionReport.report(store)")
  }
