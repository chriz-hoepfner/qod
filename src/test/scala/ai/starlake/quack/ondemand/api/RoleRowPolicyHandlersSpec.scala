package ai.starlake.quack.ondemand.api

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.runtime.testkit.StubQuackBackend
import ai.starlake.quack.ondemand.state.InMemoryControlPlaneStore
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import sttp.model.StatusCode

/** The node ORs every row policy of a role whose names fold to the table's as DuckDB binds names
  * (ASCII letters only), so a create naming a table one of the role's policies already covers is
  * refused: a second policy `region = 'EU'` beside a stored `true` would still show every row.
  */
class RoleRowPolicyHandlersSpec extends AnyFlatSpec with Matchers:

  private def freshSetup(): (RoleRowPolicyHandlers, PoolSupervisor, String) =
    val store = new InMemoryControlPlaneStore()
    val sup   = new PoolSupervisor(new StubQuackBackend(), new NodeLoadTracker, store)
    sup.createTenant(Tenant("acme")).unsafeRunSync()
    val roleId = sup.createRole("acme", "analyst").unsafeRunSync().toOption.get.id
    (new RoleRowPolicyHandlers(sup), sup, roleId)

  private val superuserScope: SessionScope.Resolver = _ => SessionScope.Superuser

  private def req(roleId: String, catalog: String, schema: String, table: String, pred: String) =
    CreateRowPolicyRequest(
      roleId = roleId,
      catalogName = catalog,
      schemaName = schema,
      tableName = table,
      predicateSql = pred
    )

  "create" should "409 policy_exists for a table a stored policy of the role names in another case" in {
    val (h, sup, roleId) = freshSetup()
    val Right(first)     =
      h.create(req(roleId, "Lake", "Sales", "Orders", "true"), None)(superuserScope)
        .unsafeRunSync(): @unchecked
    val result =
      h.create(req(roleId, "lake", "sales", "orders", "region = 'EU'"), None)(superuserScope)
        .unsafeRunSync()
    val Left((code, err)) = result: @unchecked
    code shouldBe StatusCode.Conflict
    err.error shouldBe "policy_exists"
    err.message should include(first.id)
    sup.listRowPoliciesByRole(roleId).unsafeRunSync().map(_.id) shouldBe List(first.id)
  }

  it should "keep the wildcard literal and a non-ASCII letter of another case apart" in {
    val (h, sup, roleId) = freshSetup()
    List(
      req(roleId, "*", "sales", "orders", "true"),
      req(roleId, "lake", "sales", "orders", "true"),
      req(roleId, "lake", "sales", "Ordrés", "true"),
      req(roleId, "lake", "sales", "OrdrÉs", "true")
    ).foreach(r => h.create(r, None)(superuserScope).unsafeRunSync() shouldBe a[Right[?, ?]])
    sup.listRowPoliciesByRole(roleId).unsafeRunSync() should have size 4
  }

  it should "let another role hold a policy on the same table" in {
    val (h, sup, roleId) = freshSetup()
    val other            = sup.createRole("acme", "auditor").unsafeRunSync().toOption.get.id
    h.create(req(roleId, "*", "s", "t", "true"), None)(superuserScope).unsafeRunSync() shouldBe
      a[Right[?, ?]]
    h.create(req(other, "*", "S", "T", "true"), None)(superuserScope).unsafeRunSync() shouldBe
      a[Right[?, ?]]
  }
